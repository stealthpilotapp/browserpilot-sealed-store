// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

// The folder a sealed profile's media keys get for one open (SealedMediaKeys.cpp) is made by
// bp_sealed_process_folder: it fails when the folder cannot be made (the open is refused then), and the folders left
// by processes that are gone are found by the lock their process held, never by a pid another process may now have.
//   make build/tests/media-keys-dir
//   build/tests/media-keys-dir <empty directory>

#include "ProcessFolder.h"

#include <bp/BPSealedABI.h>

#include <chrono>
#include <csignal>
#include <cstdio>
#include <fcntl.h>
#include <fstream>
#include <spawn.h>
#include <string>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

extern char** environ;

namespace {

int failures = 0;

void check(bool ok, const std::string& what)
{
    std::printf("%s %s\n", ok ? "ok  " : "FAIL", what.c_str());
    if (!ok)
        failures++;
}

bool exists(const std::string& path)
{
    struct stat info;
    return !stat(path.c_str(), &info);
}

void writeFile(const std::string& path, const std::string& text)
{
    std::ofstream(path) << text;
}

constexpr const char* prefix = "bp-mediakeys-";

// The owner of a folder, as the profile process is: it makes its folder, says where, and holds it until it is killed.
int hold(const char* parent)
{
    char path[1024];
    if (!bp_sealed_process_folder(parent, prefix, path, sizeof path))
        return 3;
    std::printf("%s\n", path);
    std::fflush(stdout);
    for (;;)
        pause();
}


// Makers and sweepers of one parent at once. A maker counts each folder of its own, or a file in it, that is
// gone before it lets go of the folder: a sweep that judged the folder before its lock existed must never remove it.
int makeRace(const char* parent, int rounds)
{
    struct rlimit limit { 4096, 4096 };
    setrlimit(RLIMIT_NOFILE, &limit);
    int lost = 0;
    char path[1024];
    for (int round = 0; round < rounds; ++round) {
        if (!bp_sealed_process_folder(parent, "bp-race-", path, sizeof path))
            return 100;
        std::string own = std::string(path) + "/owned";
        int fd = open(own.c_str(), O_WRONLY | O_CREAT | O_EXCL, 0600);
        if (fd < 0)
            lost++;
        else
            close(fd);
        usleep(50);
        lost += !exists(path) || !exists(own);
    }
    return lost > 99 ? 99 : lost;
}

int sweepRace(const char* parent, int seconds)
{
    auto end = std::chrono::steady_clock::now() + std::chrono::seconds(seconds);
    while (std::chrono::steady_clock::now() < end)
        BP::ProcessFolder::sweep(parent, "bp-race-");
    return 0;
}

pid_t spawnSelf(const std::string& self, const char* mode, const std::string& parent, const char* count)
{
    char* arguments[] = { const_cast<char*>(self.c_str()), const_cast<char*>(mode), const_cast<char*>(parent.c_str()), const_cast<char*>(count), nullptr };
    pid_t child = 0;
    return posix_spawn(&child, self.c_str(), nullptr, nullptr, arguments, environ) ? 0 : child;
}

void raceRow(const std::string& self, const std::string& root)
{
    auto parent = root + "/race";
    mkdir(parent.c_str(), 0700);
    std::vector<pid_t> sweepers, makers;
    for (int i = 0; i < 4; ++i)
        sweepers.push_back(spawnSelf(self, "--sweep-race", parent, "20"));
    for (int i = 0; i < 4; ++i)
        makers.push_back(spawnSelf(self, "--make-race", parent, "400"));
    int lost = 0, broken = 0;
    for (pid_t maker : makers) {
        int status = 0;
        if (!maker || waitpid(maker, &status, 0) != maker || !WIFEXITED(status) || WEXITSTATUS(status) >= 100)
            broken++;
        else
            lost += WEXITSTATUS(status);
    }
    for (pid_t sweeper : sweepers) {
        if (sweeper) {
            kill(sweeper, SIGKILL);
            waitpid(sweeper, nullptr, 0);
        }
    }
    std::printf("race: %d folders or files lost of 1600, %d makers failed\n", lost, broken);
    check(!broken && !lost, "makers and sweepers at once: no maker loses its folder or a file in it while it holds the folder");
}

} // namespace

int main(int argc, char** argv)
{
    if (argc == 3 && std::string(argv[1]) == "--hold")
        return hold(argv[2]);
    if (argc == 4 && std::string(argv[1]) == "--make-race")
        return makeRace(argv[2], std::stoi(argv[3]));
    if (argc == 4 && std::string(argv[1]) == "--sweep-race")
        return sweepRace(argv[2], std::stoi(argv[3]));
    if (argc < 2)
        return 2;
    std::string root = argv[1];
    char path[1024];

    auto closed = root + "/no-write";
    mkdir(closed.c_str(), 0500);
    check(!bp_sealed_process_folder(closed.c_str(), prefix, path, sizeof path), "a temporary folder without the right to write: no folder, and the open is refused");
    check(!bp_sealed_process_folder((root + "/absent").c_str(), prefix, path, sizeof path), "a temporary folder that does not exist: the same");

    auto parent = root + "/T";
    mkdir(parent.c_str(), 0700);
    // A folder a crashed process left: its lock file is there and nobody holds it. Its name has the pid of a process
    // that runs (launchd's): the pid says nothing.
    auto left = parent + "/" + prefix + "1-00000000deadbeef";
    mkdir(left.c_str(), 0700);
    writeFile(left + "/.bplock", "");
    writeFile(left + "/licence", "a licence");
    // A folder of the scheme before the lock: no lock file.
    auto earlier = parent + "/" + prefix + "99999-0000000000000001";
    mkdir(earlier.c_str(), 0700);
    writeFile(earlier + "/licence", "a licence");
    // A folder some other program keeps beside them.
    auto foreign = parent + "/someone-else";
    mkdir(foreign.c_str(), 0700);

    // A live owner's folder, made by another process that holds it.
    int pipeEnds[2];
    if (pipe(pipeEnds))
        return 2;
    posix_spawn_file_actions_t actions;
    posix_spawn_file_actions_init(&actions);
    posix_spawn_file_actions_adddup2(&actions, pipeEnds[1], 1);
    posix_spawn_file_actions_addclose(&actions, pipeEnds[0]);
    std::string self = argv[0];
    char* arguments[] = { self.data(), const_cast<char*>("--hold"), parent.data(), nullptr };
    pid_t owner = 0;
    bool spawned = !posix_spawn(&owner, self.c_str(), &actions, nullptr, arguments, environ);
    close(pipeEnds[1]);
    char line[1024] = { };
    ssize_t got = spawned ? read(pipeEnds[0], line, sizeof line - 1) : -1;
    std::string live = got > 0 ? std::string(line, static_cast<size_t>(got) - 1) : std::string();
    check(!live.empty() && exists(live), "a live owner made its folder");

    check(bp_sealed_process_folder(parent.c_str(), prefix, path, sizeof path), "this process makes its folder");
    std::string own = path;
    struct stat info;
    check(!stat(own.c_str(), &info) && S_ISDIR(info.st_mode) && (info.st_mode & 0777) == 0700, "its own, 0700");
    check(!exists(left), "a left folder whose name has the pid of a live foreign process: removed");
    check(!exists(earlier), "a left folder of the earlier scheme: removed");
    check(exists(live), "a live owner's folder: kept");
    check(exists(foreign), "another program's folder: kept");

    if (spawned) {
        kill(owner, SIGKILL);
        waitpid(owner, nullptr, 0);
    }
    check(bp_sealed_process_folder(parent.c_str(), prefix, path, sizeof path), "a second folder is made");
    check(!exists(live), "the killed owner's folder goes at the next one");
    check(exists(own), "this process's folders stay while it runs");
    raceRow(argv[0], root);
    std::printf("%d failures\n", failures);
    return failures ? 1 : 0;
}
