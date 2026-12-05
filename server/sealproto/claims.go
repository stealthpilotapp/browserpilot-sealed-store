// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

package sealproto

import (
	"fmt"
	"time"
)

// Store states of a profile's key record.
const (
	StateUnborn   = "unborn"
	StatePrepared = "prepared"
	StateActive   = "active"
)

// FormatV1 is the store format this package describes; a ticket's fmt above what a process knows is refused.
const FormatV1 = 1

// Ticket lifetimes: an open ticket renews; every other purpose gets one short ticket that does not.
const (
	OpenTicketTTL  = 15 * time.Minute
	OtherTicketTTL = 5 * time.Minute
)

// TicketRestore is a pending restore's target as the ticket names it.
type TicketRestore struct {
	Br   string `json:"br"`
	Root string `json:"root"`
	Rseq uint64 `json:"rseq"`
}

// TicketState is the ticket's st: the store state the sealed code holds the folder to.
type TicketState struct {
	State   string         `json:"state"`
	Br      string         `json:"br,omitempty"`
	Root    string         `json:"root,omitempty"`
	Rseq    uint64         `json:"rseq"`
	Clean   bool           `json:"clean"`
	Restore *TicketRestore `json:"restore,omitempty"`
}

// TicketSource names a copy's source in a fork ticket: its profile id, key id and generation.
type TicketSource struct {
	Pid string `json:"pid"`
	Kid string `json:"kid"`
	Kg  uint32 `json:"kg"`
}

// TicketFields are the ticket's signed fields beyond its identity and lifetime: everything the sealed code acts on. Binary
// values are base64url without padding, as in the rest of the ticket. Adopt: the open may convert the profile's folder
// from before sealing, while the account's grant runs or until a store an adopt keyed is active; an adopt
// has no purpose of its own, the app's conversion is an open.
type TicketFields struct {
	Pur   string        `json:"pur"`
	Kid   string        `json:"kid"`
	Kg    uint32        `json:"kg"`
	Kx    string        `json:"kx"`
	Ssn   uint32        `json:"ssn"`
	Wg    uint32        `json:"wg"`
	St    TicketState   `json:"st"`
	Wv    bool          `json:"wv"`
	Src   *TicketSource `json:"src,omitempty"`
	Own   string        `json:"own,omitempty"`
	Rts   []string      `json:"rts,omitempty"`
	Adopt bool          `json:"adopt,omitempty"`
	Fmt   int           `json:"fmt"`
}

// TicketResponse is the body that answers a proof. sk sits beside the signed ticket, not inside it: it is for the
// profile process only, while the ticket travels on to the network process.
type TicketResponse struct {
	Ticket            string    `json:"ticket"`
	ExpiresAt         time.Time `json:"expires_at"`
	RenewAfterSeconds int       `json:"renew_after_seconds"`
	SK                string    `json:"sk,omitempty"`
}

// CheckTicketFields is the sealed code's first check of a ticket: an unknown purpose, or a format newer than the
// process reads, is refused before anything else.
func CheckTicketFields(f TicketFields, knownFormat int) error {
	if !knownPurpose(f.Pur) {
		return fmt.Errorf("the ticket's purpose %q is unknown", f.Pur)
	}
	if f.Fmt > knownFormat {
		return fmt.Errorf("the ticket asks for format %d, newer than %d", f.Fmt, knownFormat)
	}
	if _, err := optionalBytes("ticket kid", f.Kid, IDBytes); err != nil || f.Kid == "" {
		return fmt.Errorf("the ticket's kid is not 16 bytes of base64url")
	}
	if _, err := optionalBytes("ticket kx", f.Kx, PublicKeyBytes); err != nil || f.Kx == "" {
		return fmt.Errorf("the ticket's kx is not 65 bytes of base64url")
	}
	if f.Src != nil {
		if f.Pur != PurposeFork {
			return fmt.Errorf("only a fork ticket names a source")
		}
		if _, err := optionalBytes("source kid", f.Src.Kid, IDBytes); err != nil || f.Src.Kid == "" || f.Src.Pid == "" {
			return fmt.Errorf("the ticket's source is not a profile and a 16-byte kid")
		}
	}
	switch f.St.State {
	case StateUnborn, StatePrepared, StateActive:
	default:
		return fmt.Errorf("the ticket's store state %q is unknown", f.St.State)
	}
	return nil
}

// PurposePolicy is what a purpose allows a profile process.
type PurposePolicy struct {
	// Seat says whether the session takes a place among open profiles.
	Seat bool `json:"seat"`
	// Network says whether the network process may make any request.
	Network bool `json:"network"`
	// Renews says whether the ticket is renewed.
	Renews bool `json:"renews"`
	// TTLSeconds is the ticket's life.
	TTLSeconds int64 `json:"ttl_seconds"`
	// Store says whether the purpose opens the store under the record's state rules.
	Store bool `json:"store"`
}

// PolicyOf returns the purpose's policy: only open takes a place and the network; maint and fork open a store without
// either and renew, since a fork re-encrypts the whole store; rewrap makes a wrap without opening the store.
func PolicyOf(pur string) (PurposePolicy, error) {
	other := PurposePolicy{TTLSeconds: int64(OtherTicketTTL / time.Second)}
	switch pur {
	case PurposeOpen:
		return PurposePolicy{Seat: true, Network: true, Renews: true, TTLSeconds: int64(OpenTicketTTL / time.Second), Store: true}, nil
	case PurposeMaint, PurposeFork:
		other.Store, other.Renews = true, true
		return other, nil
	case PurposeRewrap, PurposePre:
		return other, nil
	}
	return PurposePolicy{}, fmt.Errorf("the purpose %q is unknown", pur)
}
