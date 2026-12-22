package database

import (
	"cmp"
	"crypto/sha256"
	"encoding/binary"
	"slices"
	"sync"
	"sync/atomic"

	"golang.org/x/sync/errgroup"
)

const (
	treeFanout = 128
	tagSize    = sha256.Size
)

// unwrittenPage stands in for any level 0 node that was never written.
var unwrittenPage = &treeNode{}

// blockTag authenticates a block or, above the leaves, a whole subtree. Zero
// means nothing was ever written there.
type blockTag [tagSize]byte

// stagedTree is the tree after a commit that is not durable yet.
type stagedTree struct {
	root  blockTag
	nodes map[nodePosition]*treeNode
	// replacedSlots are where the commit's blocks were stored before.
	replacedSlots []uint64
}

// nodeImage is a node to write to its newly assigned slot.
type nodeImage struct {
	slot uint64
	node *treeNode
}

// treeNode holds its children's tags and the slots they are stored in. Only the
// tags are authenticated: a wrong slot leads to contents that fail their tag.
type treeNode struct {
	tags  [treeFanout]blockTag
	slots [treeFanout]uint64
}

// encode fills buffer, which must be a whole slot.
func (n *treeNode) encode(buffer []byte) {
	clear(buffer)
	for child := range treeFanout {
		copy(buffer[child*tagSize:], n.tags[child][:])
		binary.LittleEndian.PutUint64(buffer[treeFanout*tagSize+child*8:], n.slots[child])
	}
}

// digest is the node's tag in its parent.
func (n *treeNode) digest(level int) blockTag {
	if n.tags == ([treeFanout]blockTag{}) {
		return blockTag{}
	}
	var message [8 + treeFanout*tagSize]byte
	binary.LittleEndian.PutUint64(message[:], uint64(level))
	for child := range treeFanout {
		copy(message[8+child*tagSize:], n.tags[child][:])
	}
	return sha256.Sum256(message[:])
}

func (n *treeNode) writtenSlots() []uint64 {
	var slots []uint64
	for child, tag := range n.tags {
		if tag != (blockTag{}) {
			slots = append(slots, n.slots[child])
		}
	}
	return slots
}

// nodePosition places a node: level 0 holds the block tags.
type nodePosition struct {
	level int
	index uint64
}

func (p nodePosition) parent() nodePosition {
	return nodePosition{level: p.level + 1, index: p.index / treeFanout}
}

// tagTree is the Merkle tree over a volume's blocks. Levels above 0 stay in
// memory; level 0 is cached up to pageLimit, plus whatever is not yet saved.
// A nil node above level 0 was never written. Nodes are replaced, not edited,
// except for child slots while saving.
type tagTree struct {
	// volumeMu is the volume's lock, which stage takes to look in the cache.
	volumeMu *sync.RWMutex

	root     blockTag
	rootSlot uint64
	levels   [][]*treeNode

	unsaved map[nodePosition]struct{} // changed since they were last given a slot
	saving  map[nodePosition]struct{} // given a slot, perhaps not on disk yet

	pageLimit    int
	cachedPages  int
	recentlyRead []atomic.Bool
	evictionHand uint64
}

func (t *tagTree) top() nodePosition {
	return nodePosition{level: len(t.levels) - 1}
}

// reference returns a node's tag and slot as its parent records them.
func (t *tagTree) reference(position nodePosition) (blockTag, uint64) {
	if position == t.top() {
		return t.root, t.rootSlot
	}
	parent := t.levels[position.level+1][position.index/treeFanout]
	if parent == nil {
		return blockTag{}, noSlot
	}
	child := position.index % treeFanout
	return parent.tags[child], parent.slots[child]
}

// page returns the level 0 node at index, or false if it must be loaded first.
func (t *tagTree) page(index uint64) (*treeNode, bool) {
	if page := t.levels[0][index]; page != nil {
		t.recentlyRead[index].Store(true)
		return page, true
	}
	if tag, _ := t.reference(nodePosition{index: index}); tag == (blockTag{}) {
		return unwrittenPage, true
	}
	return nil, false
}

// stage works out the tree with entries applied. readNode reads a node from the
// disk and checks it against its tag. Each affected ancestor is hashed once.
func (t *tagTree) stage(
	entries []commitEntry,
	readNode func(position nodePosition, tag blockTag, slot uint64) (*treeNode, error),
) (stagedTree, error) {
	indexes := make([]uint64, len(entries))
	for i, entry := range entries {
		indexes[i] = entry.block / treeFanout
	}
	slices.Sort(indexes)
	indexes = slices.Compact(indexes)

	pages := make([]*treeNode, len(indexes))
	var loads errgroup.Group
	loads.SetLimit(diskParallelism)
	for i, index := range indexes {
		loads.Go(func() error {
			position := nodePosition{index: index}
			t.volumeMu.RLock()
			page, cached := t.page(index)
			tag, slot := t.reference(position)
			t.volumeMu.RUnlock()
			if cached {
				pages[i] = page
				return nil
			}
			// Tags and slots change only under commitMu, and commit holds it while staging.
			page, err := readNode(position, tag, slot)
			pages[i] = page
			return err
		})
	}
	if err := loads.Wait(); err != nil {
		return stagedTree{}, err
	}

	staged := stagedTree{nodes: make(map[nodePosition]*treeNode)}
	changed := make(map[uint64]*treeNode, len(indexes))
	for i, index := range indexes {
		updated := *pages[i]
		changed[index] = &updated
	}
	for _, entry := range entries {
		page := changed[entry.block/treeFanout]
		staged.replacedSlots = append(staged.replacedSlots, page.slots[entry.block%treeFanout])
		page.tags[entry.block%treeFanout] = entry.tag
		page.slots[entry.block%treeFanout] = entry.slot
	}
	for level := range t.levels {
		parents := make(map[uint64]*treeNode)
		for index, node := range changed {
			position := nodePosition{level: level, index: index}
			staged.nodes[position] = node
			if position == t.top() {
				staged.root = node.digest(level)
				return staged, nil
			}
			above := position.parent()
			if parents[above.index] == nil {
				updated := treeNode{}
				if current := t.levels[above.level][above.index]; current != nil {
					updated = *current
				}
				parents[above.index] = &updated
			}
			parents[above.index].tags[index%treeFanout] = node.digest(level)
		}
		changed = parents
	}
	return staged, nil
}

// promoteStagedTree makes the staged tree the current one.
func (t *tagTree) promoteStagedTree(staged stagedTree) {
	for position, node := range staged.nodes {
		t.put(position, node)
		t.unsaved[position] = struct{}{}
	}
	t.root = staged.root
}

func (t *tagTree) put(position nodePosition, node *treeNode) {
	if position.level == 0 {
		if t.levels[0][position.index] == nil {
			t.cachedPages++
		}
		t.recentlyRead[position.index].Store(true)
	}
	t.levels[position.level][position.index] = node
}

// unsavedAfter counts the nodes to save once blocks are committed as well.
func (t *tagTree) unsavedAfter(blocks []uint64) int {
	added := make(map[nodePosition]struct{})
	for _, block := range blocks {
		position := nodePosition{index: block / treeFanout}
		for position.level < len(t.levels) {
			if _, counted := t.unsaved[position]; !counted {
				added[position] = struct{}{}
			}
			position = position.parent()
		}
	}
	return len(t.unsaved) + len(added)
}

// assignSlots gives every unsaved node one of slots and records it in the
// parent. It returns what to write there and the slots that are replaced.
func (t *tagTree) assignSlots(slots []uint64) (images []nodeImage, replaced []uint64) {
	positions := make([]nodePosition, 0, len(t.unsaved))
	for position := range t.unsaved {
		positions = append(positions, position)
	}
	slices.SortFunc(positions, func(a, b nodePosition) int {
		return cmp.Or(cmp.Compare(a.level, b.level), cmp.Compare(a.index, b.index))
	})
	for i, position := range positions {
		if _, previous := t.reference(position); previous != noSlot {
			replaced = append(replaced, previous)
		}
		images = append(images, nodeImage{
			slot: slots[i], node: t.levels[position.level][position.index],
		})
		if position == t.top() {
			t.rootSlot = slots[i]
			continue
		}
		above := position.parent()
		t.levels[above.level][above.index].slots[position.index%treeFanout] = slots[i]
	}
	t.saving, t.unsaved = t.unsaved, make(map[nodePosition]struct{})
	return images, replaced
}

// evict drops pages not read lately until the cache is within its limit. Pages
// whose latest version may not be on disk stay.
func (t *tagTree) evict() {
	if len(t.levels) == 1 {
		return
	}
	pages := uint64(len(t.levels[0]))
	for range 2 * pages {
		if t.cachedPages <= t.pageLimit {
			return
		}
		if t.cachedPages <= len(t.unsaved)+len(t.saving) {
			return
		}
		index := t.evictionHand
		t.evictionHand = (t.evictionHand + 1) % pages
		if t.evictable(index) {
			t.levels[0][index] = nil
			t.cachedPages--
		}
	}
}

func (t *tagTree) evictable(index uint64) bool {
	if t.levels[0][index] == nil {
		return false
	}
	if t.recentlyRead[index].Swap(false) {
		return false
	}
	if _, unsaved := t.unsaved[nodePosition{index: index}]; unsaved {
		return false
	}
	_, saving := t.saving[nodePosition{index: index}]
	return !saving
}

func newTagTree(checkpoint Checkpoint, pageLimit int, volumeMu *sync.RWMutex) *tagTree {
	t := &tagTree{
		volumeMu:  volumeMu,
		root:      checkpoint.MerkleRoot,
		rootSlot:  checkpoint.RootSlot,
		unsaved:   make(map[nodePosition]struct{}),
		pageLimit: pageLimit,
	}
	for _, count := range treeLevels(checkpoint.BlockCount) {
		t.levels = append(t.levels, make([]*treeNode, count))
	}
	t.recentlyRead = make([]atomic.Bool, len(t.levels[0]))
	return t
}

// treeLevels returns the number of nodes at each level, level 0 first.
func treeLevels(blockCount uint64) []uint64 {
	var levels []uint64
	count := blockCount
	for {
		count = (count + treeFanout - 1) / treeFanout
		levels = append(levels, count)
		if count <= 1 {
			return levels
		}
	}
}

func treeNodeCount(blockCount uint64) uint64 {
	total := uint64(0)
	for _, count := range treeLevels(blockCount) {
		total += count
	}
	return total
}

func decodeTreeNode(encoded []byte) *treeNode {
	node := &treeNode{}
	for child := range treeFanout {
		node.tags[child] = blockTag(encoded[child*tagSize:])
		node.slots[child] = binary.LittleEndian.Uint64(encoded[treeFanout*tagSize+child*8:])
	}
	return node
}
