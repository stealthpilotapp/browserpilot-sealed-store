// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

package sealproto

import "sort"

// SealsAccepted is how many of the newest registered public releases a proof's seal may name: the current release and
// the one before it. Dev seals have no such window.
const SealsAccepted = 2

// Kinds of a seal: a public release, or a build made on a developer's Mac, which only listed accounts may open with.
const (
	KindRelease = "release"
	KindDev     = "dev"
)

// Seal statuses.
const (
	SealCurrent = "current"
	SealRevoked = "revoked"
	SealRetired = "retired"
	SealUnknown = "unknown"
)

// Release is a registered seal: seq grows with every seal registered, of either kind. An empty Kind is a release.
type Release struct {
	Rel     string `json:"rel"`
	Seq     int64  `json:"seq"`
	Revoked bool   `json:"revoked"`
	Kind    string `json:"kind,omitempty"`
}

func (r Release) isDev() bool { return r.Kind == KindDev }

// newest returns the current candidates: the SealsAccepted public releases with the highest seq among the registered
// ones, revoked ones included, so that revoking the newest release never brings an older one back, and every dev seal,
// which has no window and ends only by revocation.
func newest(all []Release) []Release {
	var releases, out []Release
	for _, release := range all {
		if release.isDev() {
			out = append(out, release)
		} else {
			releases = append(releases, release)
		}
	}
	sort.SliceStable(releases, func(i, j int) bool { return releases[i].Seq > releases[j].Seq })
	if len(releases) > SealsAccepted {
		releases = releases[:SealsAccepted]
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Seq > out[j].Seq })
	return append(releases, out...)
}

// CurrentSeals are the seals that open anything now: the current releases newest first, then the dev seals.
func CurrentSeals(all []Release) []string {
	current := []string{}
	for _, release := range newest(all) {
		if !release.Revoked {
			current = append(current, release.Rel)
		}
	}
	return current
}

// SealStatus says what a proof naming rel gets: current; revoked; retired, for good, once it fell out of the newest two;
// unknown when never registered.
func SealStatus(all []Release, rel string) string {
	for _, release := range newest(all) {
		if release.Rel == rel {
			if release.Revoked {
				return SealRevoked
			}
			return SealCurrent
		}
	}
	for _, release := range all {
		if release.Rel == rel {
			return SealRetired
		}
	}
	return SealUnknown
}
