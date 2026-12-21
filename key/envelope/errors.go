// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

package envelope

// Error is a refusal with a stable code. Callers branch on Code; Message is
// English and is shown translated by whoever shows it. Neither ever carries key
// material or a part of the envelope.
type Error struct {
	Code    string
	Message string
}

func (e *Error) Error() string { return e.Message }

// ErrorCode is the code, for callers that read a code from any error without
// knowing this package.
func (e *Error) ErrorCode() string { return e.Code }

// The codes Open and Seal refuse with.
const (
	CodeInvalid           = "ENVELOPE_INVALID"
	CodeSignatureInvalid  = "ENVELOPE_SIGNATURE_INVALID"
	CodeNotForThisMac     = "ENVELOPE_NOT_FOR_THIS_MAC"
	CodeInvalidArgument   = "INVALID_ARGUMENT"
	messageInvalid        = "The package header is damaged"
	messageSignature      = "The sender's signature is not valid. The file may have been changed."
	messageNotForThisMac  = "This file was made for another Mac"
	messageFixedHeader    = "The fixed header is required"
	messageRecipientCount = "The envelope needs from 1 to 64 recipients"
	messageIdentity       = "An identity is not usable"
	messageSenderDevice   = "The sender device is required"
	messagePackageID      = "The package id is not usable"
	messageCreatedAt      = "The creation time is not usable"
	messageTransfers      = "The transfers are not usable"
	messageRecipientTwice = "A recipient is listed twice"
	messageRecipientKey   = "A recipient key is not usable"
	messageSenderMismatch = "The sender signing key does not match its identity"
)

func fault(code, message string) *Error { return &Error{Code: code, Message: message} }

func invalid() *Error { return fault(CodeInvalid, messageInvalid) }

func badArgument(message string) *Error { return fault(CodeInvalidArgument, message) }
