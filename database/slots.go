package database

import "math/bits"

// noSlot marks a block or node that was never written. Slot 0 is never used.
const noSlot = 0

// slotSet is a set of slot numbers, one bit each.
type slotSet []uint64

func (s slotSet) add(slot uint64) { s[slot/64] |= 1 << (slot % 64) }

func (s slotSet) remove(slot uint64) { s[slot/64] &^= 1 << (slot % 64) }

func (s slotSet) contains(slot uint64) bool { return s[slot/64]&(1<<(slot%64)) != 0 }

func (s slotSet) clone() slotSet {
	return append(slotSet(nil), s...)
}

// slotAllocator hands out slots that neither the live volume nor any held
// checkpoint refers to.
type slotAllocator struct {
	slotCount uint64
	live      slotSet
	held      []slotSet // one per unreleased checkpoint, oldest first
	used      slotSet   // live and held together
	freeCount uint64
	next      uint64 // where the search for a free slot resumes
}

// allocate marks count free slots live. The caller has checked freeCount.
func (a *slotAllocator) allocate(count int) []uint64 {
	slots := make([]uint64, 0, count)
	for len(slots) < count {
		a.next = a.nextFree(a.next)
		a.live.add(a.next)
		a.used.add(a.next)
		slots = append(slots, a.next)
	}
	a.freeCount -= uint64(count)
	return slots
}

// claim marks a slot live that a replayed commit already wrote to.
func (a *slotAllocator) claim(slot uint64) {
	a.live.add(slot)
	if !a.used.contains(slot) {
		a.used.add(slot)
		a.freeCount--
	}
}

// nextFree returns the first free slot from start on, wrapping at the end.
func (a *slotAllocator) nextFree(start uint64) uint64 {
	word := start / 64
	free := ^a.used[word] &^ (1<<(start%64) - 1)
	for {
		if free != 0 {
			if slot := word*64 + uint64(bits.TrailingZeros64(free)); slot < a.slotCount {
				return slot
			}
		}
		word = (word + 1) % uint64(len(a.used))
		free = ^a.used[word]
	}
}

// release drops a slot from the live volume. Held checkpoints keep theirs.
func (a *slotAllocator) release(slot uint64) {
	a.live.remove(slot)
	for _, checkpoint := range a.held {
		if checkpoint.contains(slot) {
			return
		}
	}
	if a.used.contains(slot) {
		a.used.remove(slot)
		a.freeCount++
	}
}

// hold keeps every slot that is live now until releaseOldest drops them.
func (a *slotAllocator) hold() {
	a.held = append(a.held, a.live.clone())
}

func (a *slotAllocator) releaseOldest() {
	a.held = a.held[1:]
	a.recountUsed()
}

func (a *slotAllocator) recountUsed() {
	usedCount := 0
	for word := range a.used {
		a.used[word] = a.live[word]
		for _, checkpoint := range a.held {
			a.used[word] |= checkpoint[word]
		}
		usedCount += bits.OnesCount64(a.used[word])
	}
	a.freeCount = a.slotCount - uint64(usedCount)
}

// newSlotAllocator starts with live as both the volume and its one checkpoint.
func newSlotAllocator(slotCount uint64, live slotSet) *slotAllocator {
	live.add(noSlot)
	a := &slotAllocator{
		slotCount: slotCount,
		live:      live,
		used:      newSlotSet(slotCount),
		next:      1,
	}
	a.hold()
	a.recountUsed()
	return a
}

func newSlotSet(slotCount uint64) slotSet {
	return make(slotSet, (slotCount+63)/64)
}
