// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

package sealproto

import (
	"bytes"
	"encoding/base64"
	"time"
)

// Codes the state rules answer with.
const (
	CodeStorageStale       = "PROFILE_STORAGE_STALE"
	CodeStillOpen          = "PROFILE_STILL_OPEN"
	CodeInUse              = "PROFILE_IN_USE"
	CodeSessionEnded       = "PROFILE_SESSION_ENDED"
	CodePurposeUnsupported = "PROFILE_PURPOSE_UNSUPPORTED"
	CodeWrapConflict       = "PROFILE_WRAP_CONFLICT"
	CodeKeyMissing         = "PROFILE_KEY_MISSING"
	CodeProofInvalid       = "INVALID_ARGUMENT"
	// CodeSsnNotReserved is the server's own fault: it asked for a decision with a number not above the record's.
	CodeSsnNotReserved = "PROFILE_SSN_NOT_RESERVED"
)

// LaunchMarkBytes is the size of a launch mark (pi, dp): the Mac's boot session id (16) ‖ pid (4) ‖ the process's start
// time in microseconds (8).
const LaunchMarkBytes = 28

// Session is the latest session the server gave a ticket to.
type Session struct {
	Purpose string
	// Key is the hash of the process's signing key: a second proof by the same key is the same process.
	Key       string
	Device    string
	ExpiresAt time.Time
	Closed    bool
	Activated bool
	// Wg is the write generation the session was opened under.
	Wg uint32
	// Pi is the launch mark of the session's process: only a proof naming it as dead replaces the session.
	Pi []byte
}

// Restore is a pending restore's target: the next open is accepted with exactly this branch and root, once.
type Restore struct {
	Br   []byte
	Root []byte
	Rseq uint64
}

// Record is a profile's store record on the server.
type Record struct {
	State   string
	Br      []byte
	Tok     []byte
	Root    []byte
	Rseq    uint64
	Clean   bool
	Ssn     uint32
	Wg      uint32
	W       []byte
	Restore *Restore
	Session *Session
}

func (r Record) clone() Record {
	out := r
	out.Br, out.Tok, out.Root, out.W = bytes.Clone(r.Br), bytes.Clone(r.Tok), bytes.Clone(r.Root), bytes.Clone(r.W)
	if r.Restore != nil {
		restore := Restore{Br: bytes.Clone(r.Restore.Br), Root: bytes.Clone(r.Restore.Root), Rseq: r.Restore.Rseq}
		out.Restore = &restore
	}
	if r.Session != nil {
		session := *r.Session
		session.Pi = bytes.Clone(r.Session.Pi)
		out.Session = &session
	}
	return out
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func (r Record) ticketState(clean bool, restore *Restore) TicketState {
	st := TicketState{State: r.State, Br: b64(r.Br), Root: b64(r.Root), Rseq: r.Rseq, Clean: clean}
	if restore != nil {
		st.Restore = &TicketRestore{Br: b64(restore.Br), Root: b64(restore.Root), Rseq: restore.Rseq}
	}
	return st
}

// OpenRequest is an open proof as the state rules read it, with the ssn the server reserved for it.
type OpenRequest struct {
	Pur    string
	Key    string
	Device string
	Lk     bool
	// Pi is the process's launch mark; Dp is the mark of the live session's process this process found dead.
	Pi []byte
	Dp []byte
	St ProofState
	// Ssn is the next number of the server's reserved range: the rules never count it from the record, so
	// a record restored from an old copy cannot hand a number out again.
	Ssn uint32
}

// OpenDecision is the answer to an open: a refusal code, or the new record and what the ticket and sk carry.
type OpenDecision struct {
	Code string
	// OpenUntil is when the other session's ticket ends, with CodeStillOpen.
	OpenUntil time.Time
	// LivePi is the live session's launch mark, given with a refusal only to a proof from the same Mac: its process
	// checks that mark and comes back with dp when the process behind it is dead.
	LivePi []byte
	// Reopen says the open replaces another live process of this Mac: it spends the reopen budget.
	Reopen bool
	// ClosedUnclean says the previous session ended without a close.
	ClosedUnclean bool
	Record        Record
	Ticket        TicketState
	// SKServerHalf and SKWrap say which of the record's keys sk carries.
	SKServerHalf bool
	SKWrap       bool
}

// DecideOpen applies the open rules: one writer at a time, then the store state's own rule. A live session of another
// process is replaced only on proof that its process is dead: dp equal to its launch mark, from the same Mac, with the
// store's lock. The lock alone proves nothing, since a copy of the folder has a lock of its own. An accepted open that
// opens the store takes the reserved ssn, which must be above the record's, and a new write generation; the previous
// writer's roots are no longer accepted. It leaves clean as it is: only activation marks the record unclean, so an
// open that never activated is checked exactly again.
func DecideOpen(rec Record, req OpenRequest, now time.Time) OpenDecision {
	policy, err := PolicyOf(req.Pur)
	if err != nil || req.Pur == PurposePre {
		return OpenDecision{Code: CodePurposeUnsupported, Record: rec}
	}
	if len(req.Pi) != LaunchMarkBytes || (len(req.Dp) != 0 && len(req.Dp) != LaunchMarkBytes) {
		return OpenDecision{Code: CodeProofInvalid, Record: rec}
	}
	prev := rec.Session
	live := prev != nil && !prev.Closed && now.Before(prev.ExpiresAt)
	sameProcess := live && prev.Key == req.Key
	decision := OpenDecision{Record: rec.clone()}
	if live && !sameProcess {
		if !deadPredecessor(prev, req.Device, req.Lk, req.Dp) {
			refusal := OpenDecision{Code: CodeInUse, Record: rec}
			if req.Pur == PurposeOpen {
				refusal.Code, refusal.OpenUntil = CodeStillOpen, prev.ExpiresAt
			}
			if req.Device == prev.Device {
				refusal.LivePi = bytes.Clone(prev.Pi)
			}
			return refusal
		}
		decision.Reopen = true
	}
	decision.ClosedUnclean = prev != nil && !prev.Closed && !sameProcess
	next := &decision.Record
	clean := rec.Clean
	var restored *Restore
	if policy.Store {
		switch rec.State {
		case StateUnborn:
			if !req.St.Empty() {
				return OpenDecision{Code: CodeStorageStale, Record: rec}
			}
		case StatePrepared:
			if len(req.St.Br) != 0 && !bytes.Equal(req.St.Br, rec.Br) {
				return OpenDecision{Code: CodeStorageStale, Record: rec}
			}
			decision.SKWrap = true
		case StateActive:
			if rec.Restore != nil {
				target := rec.Restore
				if !bytes.Equal(req.St.Br, target.Br) || !bytes.Equal(req.St.Root, target.Root) || req.St.Rseq != target.Rseq {
					return OpenDecision{Code: CodeStorageStale, Record: rec}
				}
				restored = next.Restore
				next.Root, next.Rseq, next.Restore = bytes.Clone(target.Root), target.Rseq, nil
			} else {
				if !bytes.Equal(rec.Tok, req.St.Tok) && !bytes.Equal(rec.Tok, req.St.Next) {
					return OpenDecision{Code: CodeStorageStale, Record: rec}
				}
				if rec.Clean && (!bytes.Equal(req.St.Root, rec.Root) || req.St.Rseq != rec.Rseq) {
					return OpenDecision{Code: CodeStorageStale, Record: rec}
				}
				if !rec.Clean && goesBack(rec, req.St) {
					return OpenDecision{Code: CodeStorageStale, Record: rec}
				}
			}
			decision.SKWrap = true
		}
		if req.Ssn <= rec.Ssn {
			return OpenDecision{Code: CodeSsnNotReserved, Record: rec}
		}
		next.Tok = bytes.Clone(req.St.Next)
		next.Ssn = req.Ssn
		next.Wg++
	} else {
		decision.SKWrap = rec.W != nil
	}
	decision.SKServerHalf = true
	next.Session = &Session{
		Purpose:   req.Pur,
		Key:       req.Key,
		Device:    req.Device,
		ExpiresAt: now.Add(time.Duration(policy.TTLSeconds) * time.Second),
		Wg:        next.Wg,
		Pi:        bytes.Clone(req.Pi),
	}
	decision.Ticket = next.ticketState(clean, restored)
	return decision
}

// deadPredecessor says whether a proof proves the live session's process dead: dp names that session's launch mark,
// and the proof comes from the same Mac and holds the store's lock. A session with no mark is never proven dead; it
// ends with its ticket.
func deadPredecessor(live *Session, device string, lk bool, dp []byte) bool {
	return lk && device == live.Device && len(live.Pi) == LaunchMarkBytes && bytes.Equal(dp, live.Pi)
}

// goesBack says whether the proof's state is older than the committed root: a smaller rseq, or the same one with another
// root. Only an explicit restore goes back.
func goesBack(rec Record, st ProofState) bool {
	return st.Rseq < rec.Rseq || (st.Rseq == rec.Rseq && !bytes.Equal(st.Root, rec.Root))
}

// CommitRequest is a renew or close proof as the state rules read it.
type CommitRequest struct {
	Act string
	Key string
	St  ProofState
	// W is a new wrap, sent once by a renew of the birth.
	W []byte
	// Unclean is the close proof's uc: the close could not write its last manifest.
	Unclean bool
}

// CommitDecision is the answer to a renew or close.
type CommitDecision struct {
	Code   string
	Record Record
	Ticket TicketState
	// Wv says the server holds the wrap of the record's generation.
	Wv bool
	// Activated says this renew activated the session: the sealed process opened the store.
	Activated bool
}

// DecideCommit applies a renew or close, checking in order: the session holds the current write generation; a birth's
// first wrap is kept and another one for the same generation refused; the branch is the record's; the root does not go
// back; then the root is kept. The session's first renew that commits a root is its activation and marks the record
// unclean until a close.
func DecideCommit(rec Record, req CommitRequest, now time.Time) CommitDecision {
	session := rec.Session
	if session == nil || session.Key != req.Key || session.Closed || !now.Before(session.ExpiresAt) || session.Wg != rec.Wg {
		return CommitDecision{Code: CodeSessionEnded, Record: rec}
	}
	policy, err := PolicyOf(session.Purpose)
	if err != nil {
		return CommitDecision{Code: CodePurposeUnsupported, Record: rec}
	}
	next := rec.clone()
	decision := CommitDecision{}
	if policy.Store {
		switch {
		case req.Act == ActRenew && req.W != nil:
			switch {
			case rec.State == StateUnborn && len(req.St.Br) == BranchBytes:
				next.State, next.W, next.Br = StatePrepared, bytes.Clone(req.W), bytes.Clone(req.St.Br)
			case rec.State != StateUnborn && bytes.Equal(req.W, rec.W) && bytes.Equal(req.St.Br, rec.Br):
			default:
				return CommitDecision{Code: CodeWrapConflict, Record: rec}
			}
		case rec.State != StateUnborn:
			if !bytes.Equal(req.St.Br, rec.Br) {
				return CommitDecision{Code: CodeStorageStale, Record: rec}
			}
			if len(req.St.Root) != 0 {
				if goesBack(rec, req.St) {
					return CommitDecision{Code: CodeStorageStale, Record: rec}
				}
				next.State, next.Root, next.Rseq = StateActive, bytes.Clone(req.St.Root), req.St.Rseq
				if req.Act == ActRenew && !session.Activated {
					next.Session.Activated, next.Clean = true, false
					decision.Activated = true
				}
			}
		}
	}
	switch req.Act {
	case ActClose:
		next.Session.Closed = true
		if policy.Store && next.State == StateActive {
			next.Clean = !req.Unclean
		}
	case ActRenew:
		if policy.Renews {
			next.Session.ExpiresAt = now.Add(time.Duration(policy.TTLSeconds) * time.Second)
		}
	}
	decision.Record = next
	decision.Wv = next.W != nil
	decision.Ticket = next.ticketState(next.Clean, nil)
	return decision
}

// endSession takes the write right away from whoever holds it: wg + 1, and a live session ends. It says whether a live
// session ended without its close.
func endSession(next *Record, now time.Time) bool {
	next.Wg++
	s := next.Session
	if s == nil || s.Closed || !now.Before(s.ExpiresAt) {
		return false
	}
	s.Closed = true
	return true
}

// Reset gives the named id an empty store: unborn, with branch, token, root, wrap and any restore target gone, unclean.
// ssn is kept so a nonce of the old store can never come back; the write right moves on, so no process of the old store
// commits anything.
func Reset(rec Record, now time.Time) (next Record, closedUnclean bool) {
	next = rec.clone()
	next.State, next.Br, next.Tok, next.Root, next.Rseq, next.Clean, next.W, next.Restore = StateUnborn, nil, nil, nil, 0, false, nil, nil
	return next, endSession(&next, now)
}

// DecideRestore names the snapshot the next open must bring: the branch of this id and the root the person chose. A
// branch of another id, or of this id before a reset, is refused. Like a reset it takes the write right away.
func DecideRestore(rec Record, target Restore, now time.Time) (next Record, code string, closedUnclean bool) {
	if rec.State != StateActive || !bytes.Equal(target.Br, rec.Br) || len(target.Root) != RootBytes {
		return rec, CodeStorageStale, false
	}
	next = rec.clone()
	next.Restore = &Restore{Br: bytes.Clone(target.Br), Root: bytes.Clone(target.Root), Rseq: target.Rseq}
	return next, "", endSession(&next, now)
}

// DecideSource says whether a fork may read a copy's source: an active store with no live session of another process,
// or one whose process the fork proved dead as an open does (dp, the same Mac, the lock of both folders). The source's
// record does not change.
func DecideSource(rec Record, key, device string, lk bool, dp []byte, now time.Time) string {
	if rec.State != StateActive {
		return CodeStorageStale
	}
	s := rec.Session
	if s == nil || s.Closed || !now.Before(s.ExpiresAt) || s.Key == key || deadPredecessor(s, device, lk, dp) {
		return ""
	}
	return CodeInUse
}
