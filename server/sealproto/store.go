// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

package sealproto

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
)

// Sizes of the store's files.
const (
	PageBytes        = 4096
	PageReserved     = 32
	PagePlainBytes   = PageBytes - PageReserved
	ChunkPlainBytes  = 65536
	ChunkBytes       = ChunkPlainBytes + TagBytes
	SectorBytes      = 4096
	TagRecordBytes   = 32
	TagBlockBytes    = 4096
	WALHeaderBytes   = 32
	WALFrameHeader   = 24
	LabelPageAAD     = "bp/pg/v1"
	LabelChunkAAD    = "bp/bl/v1"
	PlaceMain        = 0
	PlaceWAL         = 1
	pageTailZeroSize = PageReserved - NonceBytes - TagBytes
)

// PageAAD is a database page's AAD: bp/pg/v1 ‖ 0 ‖ file salt ‖ place (0 main file, 1 WAL) ‖ index (page number in the
// main file, the frame header's offset in the WAL).
func PageAAD(fileSalt []byte, place byte, index uint64) ([]byte, error) {
	if err := need("file salt", fileSalt, SaltBytes); err != nil {
		return nil, err
	}
	if place != PlaceMain && place != PlaceWAL {
		return nil, fmt.Errorf("a page's place is 0 or 1, not %d", place)
	}
	return Info(LabelPageAAD, fileSalt, []byte{place}, binary.BigEndian.AppendUint64(nil, index)), nil
}

// EncryptPage is a database page on disk: ciphertext (4064) ‖ nonce ‖ tag ‖ 4 zero bytes. Its size and place are those
// of the plain page, so writing it touches no neighbouring byte.
func EncryptPage(fileKey, fileSalt []byte, place byte, index uint64, nonce, plain []byte) ([]byte, error) {
	if err := need("a page's plaintext", plain, PagePlainBytes); err != nil {
		return nil, err
	}
	aad, err := PageAAD(fileSalt, place, index)
	if err != nil {
		return nil, err
	}
	sealed, err := Seal(fileKey, nonce, plain, aad)
	if err != nil {
		return nil, err
	}
	out := append(sealed[:PagePlainBytes:PagePlainBytes], nonce...)
	out = append(out, sealed[PagePlainBytes:]...)
	return append(out, make([]byte, pageTailZeroSize)...), nil
}

// DecryptPage undoes EncryptPage; a page whose tag does not hold is refused.
func DecryptPage(fileKey, fileSalt []byte, place byte, index uint64, page []byte) ([]byte, error) {
	if err := need("a page", page, PageBytes); err != nil {
		return nil, err
	}
	aad, err := PageAAD(fileSalt, place, index)
	if err != nil {
		return nil, err
	}
	nonce := page[PagePlainBytes : PagePlainBytes+NonceBytes]
	tag := page[PagePlainBytes+NonceBytes : PagePlainBytes+NonceBytes+TagBytes]
	sealed := append(append([]byte{}, page[:PagePlainBytes]...), tag...)
	return Open(fileKey, nonce, sealed, aad)
}

// PageTagRecord is a page's record in the tag table: the last 32 bytes of the page on disk.
func PageTagRecord(page []byte) ([]byte, error) {
	if err := need("a page", page, PageBytes); err != nil {
		return nil, err
	}
	return append([]byte{}, page[PagePlainBytes:]...), nil
}

// ChunkAAD is an immutable file chunk's AAD: bp/bl/v1 ‖ 0 ‖ file salt ‖ chunk number (8) ‖ last (1). No full length:
// the writer streams, and the flagged last chunk is what ends the file.
func ChunkAAD(fileSalt []byte, chunk uint64, last bool) ([]byte, error) {
	if err := need("file salt", fileSalt, SaltBytes); err != nil {
		return nil, err
	}
	flag := byte(0)
	if last {
		flag = 1
	}
	return Info(LabelChunkAAD, fileSalt, binary.BigEndian.AppendUint64(nil, chunk), []byte{flag}), nil
}

// checkChunk holds a chunk to its size: every chunk but the last holds 65536 bytes; the last 1 to 65536, and none only
// as chunk 0 of an empty file.
func checkChunk(chunk uint64, last bool, size int) error {
	switch {
	case !last && size == ChunkPlainBytes:
	case last && size >= 1 && size <= ChunkPlainBytes:
	case last && size == 0 && chunk == 0:
	default:
		return fmt.Errorf("chunk %d (last %t) cannot hold %d bytes", chunk, last, size)
	}
	return nil
}

// SealChunk is one chunk of an immutable file: ciphertext ‖ tag, nonce 4 zero bytes ‖ chunk number.
func SealChunk(fileKey, fileSalt []byte, chunk uint64, last bool, plain []byte) ([]byte, error) {
	if err := checkChunk(chunk, last, len(plain)); err != nil {
		return nil, err
	}
	aad, err := ChunkAAD(fileSalt, chunk, last)
	if err != nil {
		return nil, err
	}
	return Seal(fileKey, ChunkNonce(chunk), plain, aad)
}

// OpenChunk undoes SealChunk. A file cut at a chunk boundary shows as a last chunk that opens only without the flag.
func OpenChunk(fileKey, fileSalt []byte, chunk uint64, last bool, sealed []byte) ([]byte, error) {
	if len(sealed) < TagBytes {
		return nil, errors.New("a chunk is shorter than its tag")
	}
	if err := checkChunk(chunk, last, len(sealed)-TagBytes); err != nil {
		return nil, err
	}
	aad, err := ChunkAAD(fileSalt, chunk, last)
	if err != nil {
		return nil, err
	}
	return Open(fileKey, ChunkNonce(chunk), sealed, aad)
}

// BlobContentLength is an immutable file's plain length from its size on disk: body B = size − 4096, n = ⌈B / 65552⌉
// chunks, length B − 16·n. An empty body, or one whose last chunk is shorter than a tag, is not a valid file.
func BlobContentLength(fileSize uint64) (uint64, error) {
	if fileSize <= HeaderBytes {
		return 0, errors.New("an immutable file has no chunk")
	}
	body := fileSize - HeaderBytes
	if rest := body % ChunkBytes; rest > 0 && rest < TagBytes {
		return 0, errors.New("an immutable file's last chunk is shorter than its tag")
	}
	chunks := (body + ChunkBytes - 1) / ChunkBytes
	return body - TagBytes*chunks, nil
}

// SealBlobFile is a whole immutable file: its shared header, then its chunks, the last one flagged. A writer holds at
// most one chunk; this one, for vectors and tests, takes the content at once.
func SealBlobFile(fileKey, macKey []byte, h Header, plain []byte) ([]byte, error) {
	if h.Kind != KindBlob {
		return nil, errors.New("an immutable file's header is of kind 3")
	}
	out, err := BuildHeader(macKey, h)
	if err != nil {
		return nil, err
	}
	for chunk := uint64(0); ; chunk++ {
		start := chunk * ChunkPlainBytes
		end := min(start+ChunkPlainBytes, uint64(len(plain)))
		last := end == uint64(len(plain))
		sealed, err := SealChunk(fileKey, h.Salt, chunk, last, plain[start:end])
		if err != nil {
			return nil, err
		}
		out = append(out, sealed...)
		if last {
			return out, nil
		}
	}
}

// BlobRange reads `length` bytes at `offset` of an immutable file's content, opening only the chunks that cover them
// and, first, the last chunk with its flag: a file cut at a chunk boundary is refused before any byte is given.
func BlobRange(fileKey, macKey, file []byte, offset, length uint64) ([]byte, error) {
	if len(file) < HeaderBytes {
		return nil, errors.New("an immutable file is shorter than its header")
	}
	h, err := ParseHeader(macKey, file[:HeaderBytes])
	if err != nil {
		return nil, err
	}
	if h.Kind != KindBlob {
		return nil, errors.New("not an immutable file")
	}
	total, err := BlobContentLength(uint64(len(file)))
	if err != nil {
		return nil, err
	}
	chunks := (uint64(len(file)) - HeaderBytes + ChunkBytes - 1) / ChunkBytes
	open := func(chunk uint64) ([]byte, error) {
		at := HeaderBytes + chunk*ChunkBytes
		return OpenChunk(fileKey, h.Salt, chunk, chunk == chunks-1, file[at:min(at+ChunkBytes, uint64(len(file)))])
	}
	if _, err := open(chunks - 1); err != nil {
		return nil, err
	}
	if offset > total || length > total-offset {
		return nil, errors.New("the range is beyond the file's content")
	}
	var out []byte
	for chunk := offset / ChunkPlainBytes; chunk*ChunkPlainBytes < offset+length; chunk++ {
		plain, err := open(chunk)
		if err != nil {
			return nil, err
		}
		start := chunk * ChunkPlainBytes
		out = append(out, plain[max(offset, start)-start:min(offset+length, start+uint64(len(plain)))-start]...)
	}
	return out, nil
}

func mac(key, data []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(data)
	return m.Sum(nil)
}

// TagTableRoot is the root of a tag table: SHA-256 of the sequence of each 4096-byte block's SHA-256. The body is
// always whole blocks; a database without pages has no blocks and its root is 32 zero bytes.
func TagTableRoot(body []byte) ([]byte, error) {
	if len(body)%TagBlockBytes != 0 {
		return nil, errors.New("a tag table is a whole number of 4096-byte blocks")
	}
	if len(body) == 0 {
		return make([]byte, RootBytes), nil
	}
	outer := sha256.New()
	for at := 0; at < len(body); at += TagBlockBytes {
		block := sha256.Sum256(body[at : at+TagBlockBytes])
		outer.Write(block[:])
	}
	return outer.Sum(nil), nil
}

// ManifestRoot is the root the server commits: HMAC-SHA256 under the bp/store/manifest/mac/v1 key of the manifest's
// bytes.
func ManifestRoot(key, manifest []byte) ([]byte, error) {
	if err := need("the manifest MAC key", key, KeyBytes); err != nil {
		return nil, err
	}
	return mac(key, manifest), nil
}

// OPFSLengthCellPlain is the plaintext of an OPFS file's length cell: the length big-endian ‖ 8 zero bytes. The cell is
// one XTS block under the file's key with data unit number 2⁶⁴ − 1.
func OPFSLengthCellPlain(length uint64) []byte {
	return append(binary.BigEndian.AppendUint64(nil, length), make([]byte, 8)...)
}

// OPFSLengthCellUnit is the XTS data unit number of the length cell; no sector reaches it.
const OPFSLengthCellUnit = ^uint64(0)

// ParseOPFSLengthCell reads a decrypted length cell. Non-zero padding, or a length beyond what the sectors hold, is a
// read error.
func ParseOPFSLengthCell(plain []byte, sectors uint64) (uint64, error) {
	if err := need("a length cell", plain, 16); err != nil {
		return 0, err
	}
	for _, b := range plain[8:] {
		if b != 0 {
			return 0, errors.New("the length cell's padding is not zero")
		}
	}
	length := binary.BigEndian.Uint64(plain[:8])
	if length > sectors*SectorBytes {
		return 0, errors.New("the length is beyond the file's sectors")
	}
	return length, nil
}
