package database

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
)

const (
	commitRecordMagic = "enclvlog"

	// maxCommitBlocks bounds one record; a larger flush writes several.
	maxCommitBlocks = 1024

	commitWriterOffset   = len(commitRecordMagic)
	commitSequenceOffset = commitWriterOffset + 16
	commitCountOffset    = commitSequenceOffset + 8
	commitRootOffset     = commitCountOffset + 8
	commitMACOffset      = commitRootOffset + tagSize
	commitEntriesOffset  = commitMACOffset + sha256.Size
	commitEntrySize      = 8 + tagSize + 8

	// logScanSize is how much of the log is read at a time when scanning it.
	logScanSize = 1 << 20
)

// commitEntry is one block's new tag and the slot that holds its contents.
type commitEntry struct {
	block uint64
	tag   blockTag
	slot  uint64
}

// logPosition is where the next commit record goes.
type logPosition struct {
	segment uint64
	offset  uint64
}

// commitRecord makes a batch of block writes durable. root covers the volume
// with the batch applied.
type commitRecord struct {
	writer   [16]byte
	sequence uint64
	root     blockTag
	entries  []commitEntry
}

// encode fills buffer, which must hold commitRecordSize bytes.
func (r commitRecord) encode(commitKey, buffer []byte) {
	clear(buffer)
	copy(buffer, commitRecordMagic)
	copy(buffer[commitWriterOffset:], r.writer[:])
	binary.LittleEndian.PutUint64(buffer[commitSequenceOffset:], r.sequence)
	binary.LittleEndian.PutUint64(buffer[commitCountOffset:], uint64(len(r.entries)))
	copy(buffer[commitRootOffset:], r.root[:])
	for i, entry := range r.entries {
		encoded := buffer[commitEntriesOffset+i*commitEntrySize:]
		binary.LittleEndian.PutUint64(encoded, entry.block)
		copy(encoded[8:], entry.tag[:])
		binary.LittleEndian.PutUint64(encoded[8+tagSize:], entry.slot)
	}
	copy(buffer[commitMACOffset:], authenticate(commitKey, buffer))
}

// is reports whether a record was found and is the expected one.
func (r *commitRecord) is(writer [16]byte, sequence uint64) bool {
	return r != nil && r.writer == writer && r.sequence == sequence
}

// commitLogReader reads records back from the untrusted disk.
type commitLogReader struct {
	disk       Disk
	checkpoint Checkpoint
	commitKey  []byte
}

// recordsFrom returns the unbroken run of commits from start on, which may
// continue in the other segment.
func (l commitLogReader) recordsFrom(start CommitLog) ([]commitRecord, error) {
	var records []commitRecord
	sequence := start.Sequence
	for _, segment := range []uint64{start.Segment, start.Segment ^ 1} {
		for offset := uint64(0); offset < l.checkpoint.CommitLog.SegmentSize; {
			record, err := l.read(logPosition{segment: segment, offset: offset})
			if err != nil {
				return nil, err
			}
			if !record.is(start.WriterID, sequence) {
				break
			}
			records = append(records, *record)
			offset += commitRecordSize(len(record.entries))
			sequence++
		}
	}
	return records, l.requireNoneAfter(start.WriterID, sequence)
}

// requireNoneAfter fails if writer has a commit later than sequence. Commits are
// written one at a time, so that means an earlier one was damaged or removed.
func (l commitLogReader) requireNoneAfter(writer [16]byte, sequence uint64) error {
	sectors := alignedBuffer(logScanSize)
	for segment := range uint64(2) {
		for start := uint64(0); start < l.checkpoint.CommitLog.SegmentSize; start += logScanSize {
			sectors := sectors[:min(logScanSize, l.checkpoint.CommitLog.SegmentSize-start)]
			if _, err := l.disk.ReadAt(
				sectors,
				l.checkpoint.CommitLog.logOffset(segment, start),
			); err != nil {
				return fmt.Errorf("scan commit log: %w", err)
			}
			for within := 0; within < len(sectors); within += sectorSize {
				header := sectors[within:]
				if string(header[:8]) != commitRecordMagic {
					continue
				}
				if [16]byte(header[commitWriterOffset:]) != writer {
					continue
				}
				if binary.LittleEndian.Uint64(header[commitSequenceOffset:]) <= sequence {
					continue
				}
				later, err := l.read(logPosition{segment: segment, offset: start + uint64(within)})
				if err != nil {
					return err
				}
				if later != nil {
					return fmt.Errorf("%w: commit %d is missing but %d exists",
						ErrIntegrity, sequence, later.sequence)
				}
			}
		}
	}
	return nil
}

// read returns the authentic record at position, or nil if there is none.
func (l commitLogReader) read(position logPosition) (*commitRecord, error) {
	header := alignedBuffer(sectorSize)
	diskOffset := l.checkpoint.CommitLog.logOffset(position.segment, position.offset)
	if _, err := l.disk.ReadAt(header, diskOffset); err != nil {
		return nil, fmt.Errorf("read commit record: %w", err)
	}
	if string(header[:8]) != commitRecordMagic {
		return nil, nil
	}
	count := binary.LittleEndian.Uint64(header[commitCountOffset:])
	if count > maxCommitBlocks {
		return nil, nil
	}
	size := commitRecordSize(int(count))
	if position.offset+size > l.checkpoint.CommitLog.SegmentSize {
		return nil, nil
	}
	encoded := alignedBuffer(int(size))
	if _, err := l.disk.ReadAt(encoded, diskOffset); err != nil {
		return nil, fmt.Errorf("read commit record: %w", err)
	}
	return decodeCommitRecord(l.commitKey, encoded), nil
}

// commitRecordSize is a record's size on disk, in whole sectors.
func commitRecordSize(entryCount int) uint64 {
	size := commitEntriesOffset + entryCount*commitEntrySize
	return uint64(size+sectorSize-1) / sectorSize * sectorSize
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
		writer:   [16]byte(encoded[commitWriterOffset:]),
		sequence: binary.LittleEndian.Uint64(encoded[commitSequenceOffset:]),
		root:     blockTag(encoded[commitRootOffset:]),
		entries:  make([]commitEntry, binary.LittleEndian.Uint64(encoded[commitCountOffset:])),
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
