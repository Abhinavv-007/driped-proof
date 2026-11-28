package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"math"
	"math/rand"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	formatsnote "github.com/transparency-dev/formats/note"
	"github.com/transparency-dev/merkle/proof"
	"github.com/transparency-dev/merkle/rfc6962"
	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"
)

type inclusionVector struct {
	Index int      `json:"index"`
	Proof []string `json:"proof"`
}

type consistencyVector struct {
	OldSize int      `json:"oldSize"`
	Proof   []string `json:"proof"`
}

type treeVector struct {
	Tree        int                 `json:"tree"`
	Size        int                 `json:"size"`
	Root        string              `json:"root"`
	Inclusion   []inclusionVector   `json:"inclusion"`
	Consistency []consistencyVector `json:"consistency"`
}

type tileVector struct {
	Size    int    `json:"size"`
	Path    string `json:"path"`
	Content string `json:"content"`
}

type vectors struct {
	Seed               int64        `json:"seed"`
	Trees              []treeVector `json:"trees"`
	Tiles              []tileVector `json:"tiles"`
	EntryBundles       []tileVector `json:"entryBundles"`
	Checkpoint         string       `json:"checkpoint"`
	VerifierKey        string       `json:"verifierKey"`
	CosignedCheckpoint string       `json:"cosignedCheckpoint"`
	CosignerKey        string       `json:"cosignerKey"`
	ReceiptEntry       string       `json:"receiptEntry"`
	ReceiptProof       []string     `json:"receiptProof"`
}

type storedReader []tlog.Hash

func (s storedReader) ReadHashes(indexes []int64) ([]tlog.Hash, error) {
	out := make([]tlog.Hash, len(indexes))
	for i, index := range indexes {
		if index < 0 || index >= int64(len(s)) {
			return nil, fmt.Errorf("stored hash index %d outside %d", index, len(s))
		}
		out[i] = s[index]
	}
	return out, nil
}

func entryBytes(tree, index int) []byte {
	return []byte(fmt.Sprintf("driped-proof/%d/%d", tree, index))
}

func treeRoot(entries [][]byte) []byte {
	hasher := rfc6962.DefaultHasher
	if len(entries) == 0 {
		return hasher.EmptyRoot()
	}
	if len(entries) == 1 {
		return hasher.HashLeaf(entries[0])
	}
	split := 1 << (bitsLen(uint(len(entries)-1)) - 1)
	return hasher.HashChildren(treeRoot(entries[:split]), treeRoot(entries[split:]))
}

func bitsLen(value uint) int {
	length := 0
	for value > 0 {
		length++
		value >>= 1
	}
	return length
}

func b64(bytes []byte) string { return base64.StdEncoding.EncodeToString(bytes) }

func hashStrings(hashes []tlog.Hash) []string {
	out := make([]string, len(hashes))
	for i, hash := range hashes {
		out[i] = b64(hash[:])
	}
	return out
}

func storeTree(entries [][]byte) ([]tlog.Hash, tlog.Hash, error) {
	size := len(entries)
	stored := make([]tlog.Hash, tlog.StoredHashCount(int64(size)))
	reader := storedReader(stored)
	for i, entry := range entries {
		hashes, err := tlog.StoredHashes(int64(i), entry, reader)
		if err != nil {
			return nil, tlog.Hash{}, err
		}
		start := tlog.StoredHashIndex(0, int64(i))
		copy(stored[start:], hashes)
	}
	root, err := tlog.TreeHash(int64(size), reader)
	if err != nil {
		return nil, tlog.Hash{}, err
	}
	return stored, root, nil
}

func newTree(tree, size int) ([][]byte, []tlog.Hash, tlog.Hash, error) {
	entries := make([][]byte, size)
	for i := range entries {
		entries[i] = entryBytes(tree, i)
	}
	stored, root, err := storeTree(entries)
	if err != nil {
		return nil, nil, tlog.Hash{}, err
	}
	if !bytes.Equal(root[:], treeRoot(entries)) {
		return nil, nil, tlog.Hash{}, fmt.Errorf("independent Merkle implementations disagree at tree %d size %d", tree, size)
	}
	return entries, stored, root, nil
}

func makeTreeVector(tree, size int, rng *rand.Rand) (treeVector, error) {
	entries, stored, root, err := newTree(tree, size)
	if err != nil {
		return treeVector{}, err
	}
	reader := storedReader(stored)
	out := treeVector{Tree: tree, Size: size, Root: b64(root[:])}

	inclusionCount := 3
	if size < inclusionCount {
		inclusionCount = size
	}
	seen := map[int]bool{}
	for len(out.Inclusion) < inclusionCount {
		index := rng.Intn(size)
		if seen[index] {
			continue
		}
		seen[index] = true
		goProof, err := tlog.ProveRecord(int64(size), int64(index), reader)
		if err != nil {
			return treeVector{}, err
		}
		leaf := tlog.RecordHash(entries[index])
		if err := tlog.CheckRecord(goProof, int64(size), root, int64(index), leaf); err != nil {
			return treeVector{}, err
		}
		if err := proof.VerifyInclusion(
			rfc6962.DefaultHasher,
			uint64(index),
			uint64(size),
			leaf[:],
			hashByteSlices(goProof),
			root[:],
		); err != nil {
			return treeVector{}, err
		}
		out.Inclusion = append(out.Inclusion, inclusionVector{Index: index, Proof: hashStrings(goProof)})
	}

	if size > 1 {
		oldSizes := []int{size / 2, size - 1, 1 + rng.Intn(size-1)}
		seenOld := map[int]bool{}
		for _, old := range oldSizes {
			if old <= 0 || old >= size || seenOld[old] {
				continue
			}
			seenOld[old] = true
			goProof, err := tlog.ProveTree(int64(size), int64(old), reader)
			if err != nil {
				return treeVector{}, err
			}
			oldRoot, err := tlog.TreeHash(int64(old), reader)
			if err != nil {
				return treeVector{}, err
			}
			if err := tlog.CheckTree(goProof, int64(size), root, int64(old), oldRoot); err != nil {
				return treeVector{}, err
			}
			if err := proof.VerifyConsistency(
				rfc6962.DefaultHasher,
				uint64(old),
				uint64(size),
				hashByteSlices(goProof),
				oldRoot[:],
				root[:],
			); err != nil {
				return treeVector{}, err
			}
			out.Consistency = append(out.Consistency, consistencyVector{OldSize: old, Proof: hashStrings(goProof)})
		}
	}
	return out, nil
}

func hashByteSlices(hashes []tlog.Hash) [][]byte {
	out := make([][]byte, len(hashes))
	for i := range hashes {
		out[i] = hashes[i][:]
	}
	return out
}

func rangeRoot(entries [][]byte, start, end uint64) []byte {
	if end-start == 1 {
		return rfc6962.DefaultHasher.HashLeaf(entries[start])
	}
	length := end - start
	split := uint64(1) << (bitsLen(uint(length-1)) - 1)
	return rfc6962.DefaultHasher.HashChildren(
		rangeRoot(entries, start, start+split),
		rangeRoot(entries, start+split, end),
	)
}

func tileIndexPath(index int) string {
	groups := []string{}
	value := strconv.Itoa(index)
	for len(value) > 3 {
		groups = append([]string{value[len(value)-3:]}, groups...)
		value = value[:len(value)-3]
	}
	groups = append([]string{strings.Repeat("0", 3-len(value)) + value}, groups...)
	for i := 0; i < len(groups)-1; i++ {
		groups[i] = "x" + groups[i]
	}
	return strings.Join(groups, "/")
}

func entryBundle(entries [][]byte, start, count int) []byte {
	var output bytes.Buffer
	for _, entry := range entries[start : start+count] {
		output.WriteByte(byte(len(entry) >> 8))
		output.WriteByte(byte(len(entry)))
		output.Write(entry)
	}
	return output.Bytes()
}

func selectedTileVectors(size int) ([]tileVector, []tileVector) {
	entries := make([][]byte, size)
	for i := range entries {
		entries[i] = entryBytes(999, i)
	}
	hashes := make([][][]byte, 1)
	hashes[0] = make([][]byte, size)
	for i, entry := range entries {
		hashes[0][i] = rfc6962.DefaultHasher.HashLeaf(entry)
	}
	for level := 1; ; level++ {
		scale := 1 << (8 * level)
		nodeCount := len(entries) / scale
		if nodeCount == 0 {
			break
		}
		current := make([][]byte, nodeCount)
		for index := range current {
			start := index * scale
			end := start + scale
			current[index] = rangeRoot(entries, uint64(start), uint64(end))
		}
		hashes = append(hashes, current)
	}

	var tiles []tileVector
	for level, nodes := range hashes {
		for start := 0; start < len(nodes); start += 256 {
			width := min(256, len(nodes)-start)
			path := fmt.Sprintf("tile/%d/%s", level, tileIndexPath(start/256))
			if width < 256 {
				path += fmt.Sprintf(".p/%d", width)
			}
			var body bytes.Buffer
			for _, hash := range nodes[start : start+width] {
				body.Write(hash)
			}
			tiles = append(tiles, tileVector{Size: size, Path: path, Content: b64(body.Bytes())})
		}
	}
	var bundles []tileVector
	for start := 0; start < size; start += 256 {
		width := min(256, size-start)
		path := fmt.Sprintf("tile/entries/%s", tileIndexPath(start/256))
		if width < 256 {
			path += fmt.Sprintf(".p/%d", width)
		}
		bundles = append(bundles, tileVector{
			Size: size, Path: path, Content: b64(entryBundle(entries, start, width)),
		})
	}
	return tiles, bundles
}

func signedCheckpoint() (string, string, string, []string, string, string, error) {
	seed := bytes.Repeat([]byte{0x42}, ed25519.SeedSize)
	skey, vkey, err := note.GenerateKey(bytes.NewReader(seed), "proof.driped.in/root")
	if err != nil {
		return "", "", "", nil, "", "", err
	}
	signer, err := note.NewSigner(skey)
	if err != nil {
		return "", "", "", nil, "", "", err
	}
	cosignerSeed := bytes.Repeat([]byte{0x63}, ed25519.SeedSize)
	cosignerSKey, cosignerVKey, err := note.GenerateKey(bytes.NewReader(cosignerSeed), "proof.driped.in/witness")
	if err != nil {
		return "", "", "", nil, "", "", err
	}
	cosignerSigner, err := formatsnote.NewSignerForCosignatureV1(cosignerSKey)
	if err != nil {
		return "", "", "", nil, "", "", err
	}
	cosignerVKey, err = formatsnote.VKeyToCosignatureV1(cosignerVKey)
	if err != nil {
		return "", "", "", nil, "", "", err
	}
	entries := make([][]byte, 5)
	for i := range entries {
		entries[i] = []byte(fmt.Sprintf(`{"c":"%s","kind":"fixture","t":1,"v":1}`, strings.Repeat("0", 64)))
	}
	stored, treeRootHash, err := storeTree(entries)
	if err != nil {
		return "", "", "", nil, "", "", err
	}
	if !bytes.Equal(treeRootHash[:], treeRoot(entries)) {
		return "", "", "", nil, "", "", fmt.Errorf("checkpoint root implementations disagree")
	}
	body := fmt.Sprintf("proof.driped.in/root\n5\n%s\n", b64(treeRootHash[:]))
	encoded, err := note.Sign(&note.Note{Text: body}, signer)
	if err != nil {
		return "", "", "", nil, "", "", err
	}
	cosigned, err := note.Sign(&note.Note{Text: body}, signer, cosignerSigner)
	if err != nil {
		return "", "", "", nil, "", "", err
	}
	logVerifier, err := note.NewVerifier(vkey)
	if err != nil {
		return "", "", "", nil, "", "", err
	}
	cosignerVerifier, err := formatsnote.NewVerifierForCosignatureV1(cosignerVKey)
	if err != nil {
		return "", "", "", nil, "", "", err
	}
	if _, err := note.Open(cosigned, note.VerifierList(logVerifier, cosignerVerifier)); err != nil {
		return "", "", "", nil, "", "", fmt.Errorf("Go cosignature failed to verify: %w", err)
	}
	proof, err := tlog.ProveRecord(5, 2, storedReader(stored))
	if err != nil {
		return "", "", "", nil, "", "", err
	}
	return string(encoded), vkey, b64(entries[2]), hashStrings(proof), string(cosigned), cosignerVKey, nil
}

func verifyTypeScriptCheckpoint(path string) error {
	var vector struct {
		SignedNote          string `json:"signedNote"`
		LogVerifierKey      string `json:"logVerifierKey"`
		CosignerVerifierKey string `json:"cosignerVerifierKey"`
	}
	encoded, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(encoded, &vector); err != nil {
		return err
	}
	logVerifier, err := note.NewVerifier(vector.LogVerifierKey)
	if err != nil {
		return err
	}
	cosignerVerifier, err := formatsnote.NewVerifierForCosignatureV1(vector.CosignerVerifierKey)
	if err != nil {
		return err
	}
	if _, err := note.Open([]byte(vector.SignedNote), note.VerifierList(logVerifier, cosignerVerifier)); err != nil {
		return fmt.Errorf("TypeScript cosigned checkpoint failed to verify: %w", err)
	}
	return nil
}

func main() {
	count := flag.Int("count", 32, "number of deterministic random trees")
	outPath := flag.String("out", "", "output JSON path; stdout when empty")
	verifyTSPath := flag.String("verify-ts", "", "verify a TypeScript-signed checkpoint and cosignature JSON")
	flag.Parse()
	if *count < 1 {
		fmt.Fprintln(os.Stderr, "count must be positive")
		os.Exit(2)
	}
	const seed = int64(0x445249504544)
	rng := rand.New(rand.NewSource(seed))
	output := vectors{Seed: seed}
	for tree := 0; tree < *count; tree++ {
		size := 1 + int(math.Exp(rng.Float64()*math.Log(2001)))
		if size > 2000 {
			size = 2000
		}
		vector, err := makeTreeVector(tree, size, rng)
		if err != nil {
			fmt.Fprintf(os.Stderr, "tree %d: %v\n", tree, err)
			os.Exit(1)
		}
		output.Trees = append(output.Trees, vector)
	}
	sizes := []int{1, 255, 256, 257, 513}
	if *count >= 1000 {
		sizes = append(sizes, 65535, 65536, 65537)
	}
	for _, size := range sizes {
		tiles, bundles := selectedTileVectors(size)
		output.Tiles = append(output.Tiles, tiles...)
		output.EntryBundles = append(output.EntryBundles, bundles...)
	}
	checkpoint, vkey, receiptEntry, receiptProof, cosignedCheckpoint, cosignerKey, err := signedCheckpoint()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	output.Checkpoint, output.VerifierKey = checkpoint, vkey
	output.CosignedCheckpoint, output.CosignerKey = cosignedCheckpoint, cosignerKey
	output.ReceiptEntry, output.ReceiptProof = receiptEntry, receiptProof
	if *verifyTSPath != "" {
		if err := verifyTypeScriptCheckpoint(*verifyTSPath); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}
	encoded, err := json.Marshal(output)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if *outPath == "" || *outPath == "-" {
		_, err = os.Stdout.Write(append(encoded, '\n'))
	} else {
		if err = os.MkdirAll(filepath.Dir(*outPath), 0o755); err == nil {
			err = os.WriteFile(*outPath, append(encoded, '\n'), 0o644)
		}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
