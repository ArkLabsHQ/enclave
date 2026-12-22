package database

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
)

const (
	commitRecordMagic = "enclvlog"

	// maxCommitEntries bounds one record; a larger flush writes several.
	maxCommitEntries = 1024

	// commitLogSegmentCount is the number of segments the log alternates between.
	commitLogSegmentCount uint64 = 2

	commitWriterOffset     = len(commitRecordMagic)
	commitSequenceOffset   = commitWriterOffset + 16
	commitCountOffset      = commitSequenceOffset + 8
	commitMerkleRootOffset = commitCountOffset + 8
	commitMACOffset        = commitMerkleRootOffset + tagSize
	commitEntriesOffset    = commitMACOffset + sha256.Size
	commitEntrySize        = 8 + tagSize + 8
)

// commitEntry is one block's new tag and the slot that holds its contents.
type commitEntry struct {
	block uint64
	tag   blockTag
	slot  uint64
}

// commitRecord makes a batch of block writes durable. merkleRoot covers the volume
// with the batch applied.
type commitRecord struct {
	writer     [16]byte
	sequence   uint64
	merkleRoot blockTag
	entries    []commitEntry
}

// commitLogReader reads records back from the untrusted disk.
type commitLogReader struct {
	CommitLog // where replay starts, and the segment size
	disk      Disk
	commitKey []byte
}

// recordsFrom returns the commits made after the checkpoint, in order. It looks at
// every sector of both segments, so a damaged commit cannot hide the ones after it.
func (l commitLogReader) recordsFrom() ([]commitRecord, error) {
	recordBySequence := make(map[uint64]*commitRecord)
	sectors := alignedBuffer(int(l.SegmentSize))
	for segment := range commitLogSegmentCount {
		if _, err := l.disk.ReadAt(sectors, l.logOffset(segment, 0)); err != nil {
			return nil, fmt.Errorf("read commit log: %w", err)
		}
		// A record can start at any sector.
		for offset := 0; offset < len(sectors); offset += sectorSize {
			if record := l.commitRecordAt(sectors[offset:]); record != nil {
				recordBySequence[record.sequence] = record
			}
		}
	}

	// Commits are written one at a time, so a gap means one was damaged or removed.
	records := make([]commitRecord, 0, len(recordBySequence))
	for sequence := l.Sequence; len(records) < len(recordBySequence); sequence++ {
		record, ok := recordBySequence[sequence]
		if !ok {
			return nil, fmt.Errorf("%w: commit %d is missing but later ones exist",
				ErrIntegrity, sequence)
		}
		records = append(records, *record)
	}
	return records, nil
}

// commitRecordAt returns the record that starts sectors, or nil unless this writer
// made it after the checkpoint and it is authentic.
func (l commitLogReader) commitRecordAt(sectors []byte) *commitRecord {
	if string(sectors[:len(commitRecordMagic)]) != commitRecordMagic {
		return nil
	}
	if [16]byte(sectors[commitWriterOffset:]) != l.WriterID {
		return nil
	}
	if binary.LittleEndian.Uint64(sectors[commitSequenceOffset:]) < l.Sequence {
		return nil
	}
	count := binary.LittleEndian.Uint64(sectors[commitCountOffset:])
	if count > maxCommitEntries {
		return nil
	}
	size := commitRecordSize(int(count))
	if size > uint64(len(sectors)) {
		return nil
	}
	return decodeCommitRecord(l.commitKey, sectors[:size])
}

// commitRecordSize is a record's size on disk, in whole sectors.
func commitRecordSize(entryCount int) uint64 {
	size := commitEntriesOffset + entryCount*commitEntrySize
	return uint64(size+sectorSize-1) / sectorSize * sectorSize
}

// encodeCommitRecord returns record as it is written to the disk: aligned, in
// whole sectors.
func encodeCommitRecord(commitKey []byte, record commitRecord) []byte {
	buffer := alignedBuffer(int(commitRecordSize(len(record.entries))))
	copy(buffer, commitRecordMagic)
	copy(buffer[commitWriterOffset:], record.writer[:])
	binary.LittleEndian.PutUint64(buffer[commitSequenceOffset:], record.sequence)
	binary.LittleEndian.PutUint64(buffer[commitCountOffset:], uint64(len(record.entries)))
	copy(buffer[commitMerkleRootOffset:], record.merkleRoot[:])
	for i, entry := range record.entries {
		encoded := buffer[commitEntriesOffset+i*commitEntrySize:]
		binary.LittleEndian.PutUint64(encoded, entry.block)
		copy(encoded[8:], entry.tag[:])
		binary.LittleEndian.PutUint64(encoded[8+tagSize:], entry.slot)
	}
	copy(buffer[commitMACOffset:], authenticate(commitKey, buffer))
	return buffer
}

// decodeCommitRecord returns nil unless the record is authentic. The MAC covers
// the whole buffer, so an authentic record's count always fits its length.
func decodeCommitRecord(commitKey, encoded []byte) *commitRecord {
	mac := blockTag(encoded[commitMACOffset:])
	clear(encoded[commitMACOffset : commitMACOffset+sha256.Size])
	if !hmac.Equal(mac[:], authenticate(commitKey, encoded)) {
		return nil
	}
	record := &commitRecord{
		writer:     [16]byte(encoded[commitWriterOffset:]),
		sequence:   binary.LittleEndian.Uint64(encoded[commitSequenceOffset:]),
		merkleRoot: blockTag(encoded[commitMerkleRootOffset:]),
		entries:    make([]commitEntry, binary.LittleEndian.Uint64(encoded[commitCountOffset:])),
	}
	for i := range record.entries {
		entry := encoded[commitEntriesOffset+i*commitEntrySize:]
		record.entries[i] = commitEntry{
			block: binary.LittleEndian.Uint64(entry),
			tag:   blockTag(entry[8:]),
			slot:  binary.LittleEndian.Uint64(entry[8+tagSize:]),
		}
	}
	return record
}
