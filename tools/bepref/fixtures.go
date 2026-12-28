package main

import (
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"sort"
	"strconv"
	"strings"

	bep "github.com/syncthing/syncthing/internal/gen/bep"
	"google.golang.org/protobuf/proto"
)

// fixture is one canonical BEP wire payload. Name is the upstream message
// type name; file returns its lowercased testingx.hex path.
type fixture struct {
	Name    string
	Message proto.Message
}

func (f fixture) file() string {
	return strings.ToLower(f.Name) + ".hex"
}

func digest(label string) []byte {
	sum := sha256.Sum256([]byte(label))
	return sum[:]
}

func fill(label string, n int) []byte {
	out := make([]byte, 0, n)
	for i := 0; len(out) < n; i++ {
		sum := sha256.Sum256([]byte(label + "/" + strconv.Itoa(i)))
		out = append(out, sum[:]...)
	}
	return out[:n]
}

func shortID(id []byte) uint64 {
	return binary.BigEndian.Uint64(id[:8])
}

func counter(id []byte, value uint64) *bep.Counter {
	return &bep.Counter{Id: shortID(id), Value: value}
}

func vector(counters ...*bep.Counter) *bep.Vector {
	sort.Slice(counters, func(i, j int) bool { return counters[i].Id < counters[j].Id })
	return &bep.Vector{Counters: counters}
}

func blocksHash(blocks []*bep.BlockInfo) []byte {
	h := sha256.New()
	for _, block := range blocks {
		h.Write(block.Hash)
	}
	return h.Sum(nil)
}

func sha256Of(data []byte) []byte {
	sum := sha256.Sum256(data)
	return sum[:]
}

// encryptedName produces the base32hex path shape used by Syncthing for
// receive-encrypted folders. The encrypted fixture is synthetic, so the
// ciphertext is deterministic test data rather than a decryptable payload.
func encryptedName(label string) string {
	raw := base32.HexEncoding.WithPadding(base32.NoPadding).EncodeToString(fill(label, 27))
	return raw[:1] + ".syncthing-enc/" + raw[1:3] + "/" + raw[3:]
}

func encryptedVersion(v *bep.Vector) *bep.Vector {
	var total uint64
	for _, c := range v.Counters {
		total += c.Value
	}
	// Syncthing's receive-encrypted wrapper uses a single counter with ID 1
	// holding the sum of the real version vector.
	return &bep.Vector{Counters: []*bep.Counter{{Id: 1, Value: total}}}
}

func unixPlatform() *bep.PlatformData {
	return &bep.PlatformData{
		Unix: &bep.UnixData{
			OwnerName: "matt",
			GroupName: "staff",
			Uid:       1000,
			Gid:       1000,
		},
	}
}

// linuxPlatform is the platform data a Linux peer would normally send.
func linuxPlatform() *bep.PlatformData {
	p := unixPlatform()
	p.Linux = &bep.XattrData{Xattrs: []*bep.Xattr{{
		Name:  "user.syncthing.test",
		Value: []byte("linux\x00value\xff"),
	}}}
	return p
}

// fullPlatform carries one realistic example of every PlatformData variant so
// the fixture exercises all nested platform fields, not just one host OS.
func fullPlatform() *bep.PlatformData {
	p := linuxPlatform()
	p.Windows = &bep.WindowsData{
		OwnerName:    `BUILTIN\Administrators`,
		OwnerIsGroup: true,
	}
	p.Darwin = &bep.XattrData{Xattrs: []*bep.Xattr{{
		Name:  "com.apple.metadata:com_apple_backup_excludeItem",
		Value: []byte("com.apple.backupd"),
	}}}
	p.Freebsd = &bep.XattrData{Xattrs: []*bep.Xattr{{
		Name:  "user.freebsd",
		Value: []byte("freebsd"),
	}}}
	p.Netbsd = &bep.XattrData{Xattrs: []*bep.Xattr{{
		Name:  "user.netbsd",
		Value: []byte("netbsd"),
	}}}
	return p
}

// canonicalFixtures returns every generated BEP message in a stable order.
// All values are fixed constants so repeated runs produce identical bytes.
func canonicalFixtures() []fixture {
	alphaID := digest("device/alpha")
	betaID := digest("device/beta")
	gammaID := digest("device/gamma")

	oldVersion := vector(
		counter(alphaID, 1735689611),
		counter(betaID, 1735689602),
	)
	dirVersion := vector(
		counter(alphaID, 1735689501),
		counter(betaID, 1735689502),
	)
	linkVersion := vector(counter(alphaID, 1735689701))
	updatedVersion := vector(
		counter(alphaID, 1735690011),
		counter(betaID, 1735689602),
	)
	deletedVersion := vector(
		counter(alphaID, 1735689801),
		counter(betaID, 1735689802),
	)
	forgetVersion := vector(counter(alphaID, 1735689901))

	responseData := fill("response/data", 17)
	updatedTail := fill("block/src/main.go/updated/1", 20)

	oldBlocks := []*bep.BlockInfo{
		{Hash: digest("block/src/main.go/0"), Offset: 0, Size: 131072},
		{Hash: digest("block/src/main.go/1"), Offset: 131072, Size: 131072},
		{Hash: sha256Of(responseData), Offset: 262144, Size: 17},
	}
	oldBlocksHash := blocksHash(oldBlocks)

	updatedBlocks := []*bep.BlockInfo{
		{Hash: oldBlocks[0].Hash, Offset: 0, Size: 131072},
		{Hash: sha256Of(updatedTail), Offset: 131072, Size: 20},
	}
	updatedBlocksHash := blocksHash(updatedBlocks)

	encryptedBlocks := []*bep.BlockInfo{
		{Hash: fill("block/encrypted/src/main.go/0", 48), Offset: 0, Size: 131112},
		{Hash: fill("block/encrypted/src/main.go/1", 48), Offset: 131112, Size: 1064},
	}

	hello := &bep.Hello{
		DeviceName:     "syncomatic-linux",
		ClientName:     "syncthing",
		ClientVersion:  "v2.2.0",
		NumConnections: 2,
		Timestamp:      1735689600123,
	}

	header := &bep.Header{
		Type:        bep.MessageType_MESSAGE_TYPE_INDEX_UPDATE,
		Compression: bep.MessageCompression_MESSAGE_COMPRESSION_LZ4,
	}

	clusterConfig := &bep.ClusterConfig{
		Folders: []*bep.Folder{
			{
				Id:         "code",
				Label:      "Code Share",
				Type:       bep.FolderType_FOLDER_TYPE_SEND_RECEIVE,
				StopReason: bep.FolderStopReason_FOLDER_STOP_REASON_RUNNING,
				Devices: []*bep.Device{
					{
						Id:                       alphaID,
						Name:                     "alpha-workstation",
						Addresses:                []string{"tcp://192.0.2.10:22000", "quic://192.0.2.10:22000", "dynamic"},
						Compression:              bep.Compression_COMPRESSION_ALWAYS,
						CertName:                 "alpha-workstation",
						MaxSequence:              1735690042,
						Introducer:               true,
						IndexId:                  0x9e3779b97f4a7c15,
						SkipIntroductionRemovals: true,
					},
					{
						Id:          betaID,
						Name:        "beta-nas",
						Addresses:   []string{"tcp://198.51.100.20:22000"},
						Compression: bep.Compression_COMPRESSION_NEVER,
						CertName:    "beta-nas",
						MaxSequence: 17777,
						IndexId:     0x0123456789abcdef,
					},
				},
			},
			{
				Id:         "photos",
				Label:      "Family Photos",
				Type:       bep.FolderType_FOLDER_TYPE_RECEIVE_ENCRYPTED,
				StopReason: bep.FolderStopReason_FOLDER_STOP_REASON_PAUSED,
				Devices: []*bep.Device{
					{
						Id:          alphaID,
						Name:        "alpha-workstation",
						Addresses:   []string{"tcp://192.0.2.10:22000"},
						Compression: bep.Compression_COMPRESSION_METADATA,
						CertName:    "alpha-workstation",
						MaxSequence: 1735690042,
						Introducer:  true,
					},
					{
						Id:                      gammaID,
						Name:                    "gamma-phone",
						Addresses:               []string{"quic://203.0.113.30:22000"},
						Compression:             bep.Compression_COMPRESSION_METADATA,
						CertName:                "gamma-phone",
						MaxSequence:             9001,
						EncryptionPasswordToken: fill("token/photos/gamma", 32),
					},
				},
			},
		},
		Secondary: true,
	}

	index := &bep.Index{
		Folder:       "code",
		LastSequence: 43,
		Files: []*bep.FileInfo{
			{
				Name:        "src/main.go",
				Size:        262161,
				ModifiedS:   1735689600,
				ModifiedBy:  shortID(alphaID),
				Version:     oldVersion,
				Sequence:    41,
				Blocks:      oldBlocks,
				BlocksHash:  oldBlocksHash,
				Type:        bep.FileInfoType_FILE_INFO_TYPE_FILE,
				Permissions: 0o644,
				ModifiedNs:  987654321,
				BlockSize:   131072,
				Platform:    fullPlatform(),
			},
			{
				Name:        "src/vendor",
				ModifiedS:   1735689500,
				ModifiedBy:  shortID(betaID),
				Version:     dirVersion,
				Sequence:    42,
				Type:        bep.FileInfoType_FILE_INFO_TYPE_DIRECTORY,
				Permissions: 0o755,
				ModifiedNs:  111222333,
				Platform:    unixPlatform(),
			},
			{
				Name:          "docs/current",
				ModifiedS:     1735689700,
				ModifiedBy:    shortID(betaID),
				Version:       linkVersion,
				Sequence:      43,
				SymlinkTarget: []byte("../releases/v2.2.0"),
				Type:          bep.FileInfoType_FILE_INFO_TYPE_SYMLINK,
				Permissions:   0o777,
				ModifiedNs:    222333444,
				Platform:      unixPlatform(),
			},
		},
	}

	indexUpdate := &bep.IndexUpdate{
		Folder:       "code",
		LastSequence: 46,
		PrevSequence: 43,
		Files: []*bep.FileInfo{
			{
				Name:               "src/main.go",
				Size:               131092,
				ModifiedS:          1735690000,
				ModifiedBy:         shortID(alphaID),
				Version:            updatedVersion,
				Sequence:           44,
				Blocks:             updatedBlocks,
				BlocksHash:         updatedBlocksHash,
				PreviousBlocksHash: oldBlocksHash,
				Type:               bep.FileInfoType_FILE_INFO_TYPE_FILE,
				Permissions:        0o644,
				ModifiedNs:         234567890,
				BlockSize:          131072,
				Platform:           linuxPlatform(),
			},
			{
				Name:          "src/old",
				ModifiedS:     1735689800,
				ModifiedBy:    shortID(betaID),
				Version:       deletedVersion,
				Sequence:      45,
				Type:          bep.FileInfoType_FILE_INFO_TYPE_DIRECTORY,
				Deleted:       true,
				Invalid:       true,
				NoPermissions: true,
			},
			{
				Name:        encryptedName("encrypted/src/main.go"),
				Size:        132176,
				ModifiedS:   1234567890,
				Version:     encryptedVersion(updatedVersion),
				Sequence:    46,
				Blocks:      encryptedBlocks,
				Encrypted:   fill("encrypted/fileinfo/src/main.go", 144),
				Type:        bep.FileInfoType_FILE_INFO_TYPE_FILE,
				Permissions: 0o644,
				BlockSize:   131112,
			},
		},
	}

	request := &bep.Request{
		Id:            7,
		Folder:        "code",
		Name:          "src/main.go",
		Offset:        262144,
		Size:          17,
		Hash:          sha256Of(responseData),
		FromTemporary: true,
		BlockNo:       2,
	}

	response := &bep.Response{
		Id:   9,
		Data: []byte("src/missing.txt"),
		Code: bep.ErrorCode_ERROR_CODE_NO_SUCH_FILE,
	}

	downloadProgress := &bep.DownloadProgress{
		Folder: "code",
		Updates: []*bep.FileDownloadProgressUpdate{
			{
				UpdateType:   bep.FileDownloadProgressUpdateType_FILE_DOWNLOAD_PROGRESS_UPDATE_TYPE_APPEND,
				Name:         "src/main.go",
				Version:      updatedVersion,
				BlockIndexes: []int32{0, 1},
				BlockSize:    131072,
			},
			{
				UpdateType: bep.FileDownloadProgressUpdateType_FILE_DOWNLOAD_PROGRESS_UPDATE_TYPE_FORGET,
				Name:       "docs/old.txt",
				Version:    forgetVersion,
			},
		},
	}

	ping := &bep.Ping{}

	closeMessage := &bep.Close{Reason: "shutting down"}

	return []fixture{
		{Name: "Hello", Message: hello},
		{Name: "Header", Message: header},
		{Name: "ClusterConfig", Message: clusterConfig},
		{Name: "Index", Message: index},
		{Name: "IndexUpdate", Message: indexUpdate},
		{Name: "Request", Message: request},
		{Name: "Response", Message: response},
		{Name: "DownloadProgress", Message: downloadProgress},
		{Name: "Ping", Message: ping},
		{Name: "Close", Message: closeMessage},
	}
}
