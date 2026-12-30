package client

import (
	"errors"
)

var (
	errWrite                  = errors.New("failed to write packet")
	errUnexpectedPacketFlags  = errors.New("failed to read packet: unexpected flags")
	errUnexpectedPacketSource = errors.New("failed to read packet: unexpected source")
	errUnexpectedPacket       = errors.New("failed to read packet: unexpected type or structure")

	errInvalidPacketAuthenticator = errors.New("invalid authenticator")
	errUnusableTimestamps         = errors.New("unusable packet timestamps")
)

var (
	// ErrFilterPending is returned by a Filter while a burst is incomplete.
	ErrFilterPending = errors.New("lucky packet pending: more samples needed")
	// ErrFilterRejected is returned by a Filter, and by measurements using
	// it, if the lucky packet of a burst is rejected.
	ErrFilterRejected = errors.New("lucky packet rejected: round trip delay out of range")
)
