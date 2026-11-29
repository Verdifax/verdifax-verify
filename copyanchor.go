package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Verdifax/verdifax-verify/internal/rekorverify"
)

// Round 67, N53 (decided by Robert, November 28, 2026: log every statement).
// A copy statement's own stated_at is written by the key's holder, so a
// retired or leaked copy-statement key could sign a statement dated inside
// its period. Each statement is therefore logged on the public log as a
// hashedrekord entry signed by the copy-statement key itself, over the
// statement's SHA-256 (the digest the statement's signature already signs).
// The hosted service serves the entry in the header
// X-Verdifax-Hosted-Copy-Anchor, base64url JSON, and --copy-anchor takes it.
// The key's period is then judged by the log's integrated time, which the
// log signs (the signed entry timestamp) and the key's holder does not
// control, as a log-signing key's period is judged for its entries.
//
// The 279 statements the hosted service served before statements were
// logged, every copy it then held (read from its backup as it was at 21:01:30
// UTC on November 28, 2026, before the first logged statement; v0.43.0
// pinned only the 132 behind the hardware demo links and run 284's link), are
// accepted without an entry, only by their SHA-256 below,
// and their period is judged by their stated_at as before; no other
// statement is accepted without its entry. A superseded statement saved
// before the switch is not in this list.

// copyStatementAnchor is the public-log entry of one statement, in the JSON
// names a record's rekor_anchor uses.
type copyStatementAnchor struct {
	LogEntryID           string   `json:"log_entry_id"`
	LogID                string   `json:"log_id"`
	LeafHashHex          string   `json:"leaf_hash"`
	EntryBody            string   `json:"entry_body"`
	LogIndex             int64    `json:"log_index"`
	TreeSize             int64    `json:"tree_size"`
	RootHashHex          string   `json:"root_hash"`
	InclusionPath        []string `json:"inclusion_path"`
	Checkpoint           string   `json:"checkpoint"`
	SignedEntryTimestamp string   `json:"signed_entry_timestamp"`
	IntegratedTime       int64    `json:"integrated_time"`
}

// copyStatementWhen is the time a statement is judged by, and where it came from.
type copyStatementWhen struct {
	LoggedAt        string
	LogEntryID      string
	ServedBeforeLog bool
	StatedAt        string
}

func (w copyStatementWhen) describe() string {
	if w.ServedBeforeLog {
		return "stated " + w.StatedAt + " (served before statements were logged)"
	}
	return "logged " + w.LoggedAt + " (public-log entry " + w.LogEntryID + ")"
}

// copyStatementLogTime returns the unix time a statement is judged by: its
// entry's integrated time, after the entry verifies offline (inclusion,
// checkpoint, signed entry timestamp), names this statement's SHA-256 and is
// signed by the same copy-statement key as the statement; or, with no
// entry, its stated_at, only for a statement in copyStatementsBeforeLog.
func copyStatementLogTime(raw []byte, signerFP, anchor string, stated time.Time) (int64, copyStatementWhen, error) {
	sum := sha256.Sum256(raw)
	digest := hex.EncodeToString(sum[:])
	when := copyStatementWhen{StatedAt: stated.UTC().Format(time.RFC3339Nano)}
	if strings.TrimSpace(anchor) == "" {
		if copyStatementServedBeforeLog(digest) {
			when.ServedBeforeLog = true
			return stated.Unix(), when, nil
		}
		return 0, when, errors.New("the statement carries no public-log entry: give the X-Verdifax-Hosted-Copy-Anchor header it was served with in --copy-anchor (only the statements served before statements were logged are accepted without one)")
	}
	js, decErr := base64.RawURLEncoding.DecodeString(strings.TrimSpace(anchor))
	if decErr != nil {
		return 0, when, errors.New("the --copy-anchor value is not base64url, as the X-Verdifax-Hosted-Copy-Anchor header carries it")
	}
	var a copyStatementAnchor
	if jsonErr := json.Unmarshal(js, &a); jsonErr != nil {
		return 0, when, errors.New("the --copy-anchor value is not a public-log entry")
	}
	if !strings.EqualFold(a.LeafHashHex, digest) {
		return 0, when, fmt.Errorf("the public-log entry is for %s, and the SHA-256 of the statement is %s", a.LeafHashHex, digest)
	}
	if verifyErr := rekorAnchorVerifier(rekorverify.AnchorInput{
		LeafHashHex: digest, EntryBody: a.EntryBody, LogIndex: a.LogIndex, TreeSize: a.TreeSize,
		RootHashHex: a.RootHashHex, InclusionPath: a.InclusionPath, Checkpoint: a.Checkpoint, LogID: a.LogID,
		LogEntryID: a.LogEntryID, IntegratedTime: a.IntegratedTime, SignedEntryTimestamp: a.SignedEntryTimestamp,
	}); verifyErr != nil {
		return 0, when, fmt.Errorf("the public-log entry of the statement does not verify: %v", verifyErr)
	}
	body, bodyErr := base64.StdEncoding.DecodeString(a.EntryBody)
	if bodyErr != nil {
		return 0, when, errors.New("the statement's public-log entry body is not base64")
	}
	entryFP, signerErr := rekorverify.EntrySigner(body)
	if signerErr != nil {
		return 0, when, fmt.Errorf("the public-log entry of the statement: %v", signerErr)
	}
	if !strings.EqualFold(entryFP, signerFP) {
		return 0, when, fmt.Errorf("the public-log entry of the statement is signed by key %s..., not by the copy-statement key that signed the statement", entryFP[:16])
	}
	when.LoggedAt = time.Unix(a.IntegratedTime, 0).UTC().Format(time.RFC3339)
	when.LogEntryID = a.LogEntryID
	return a.IntegratedTime, when, nil
}

// copyStatementServedBeforeLog reports whether a statement is one of those
// in copyStatementsBeforeLog; tests of the other checks replace it.
var copyStatementServedBeforeLog = func(digest string) bool { return copyStatementsBeforeLog[digest] }

// copyStatementsBeforeLog are the SHA-256 values of the 279 statements the
// hosted service served before statements were logged, one for every copy it
// then held: 132 read from its public links on November 28, 2026 (v0.43.0),
// and the other 147 read from its backup as it was at 21:01:30 UTC that day
// (v0.43.1). The list never grows again.
var copyStatementsBeforeLog = map[string]bool{
	"d648c6535153b18781c8f044f9dd15ecf71ca7ed87e96459d8accae4fdeb5ab6": true, // 73653fdb bundle, sequence 1316
	"462dd97da69ad681afd01d364bbabf84570b17378643727b39fb2b296773d6dc": true, // 8736212a bundle, sequence 1317
	"e81f625e24ff6b5d6661a5485e3721cef0eff1f97f5901744fe107f76f91337e": true, // 60b9b37f bundle, sequence 1318
	"7f6f514457b45ca951cf932b331d089ad4bb40b1a635505bd63da51750a253f5": true, // eed06ad7 bundle, sequence 1319
	"cfb82f4ccebf1b64589992982f6764f22cb5d897d9faa9403889861ea8d909d3": true, // 8fbcf760 bundle, sequence 1320
	"fcaad960240f7bff60cb3b30c6b065b935f0560a7acf3bcc0f7319ce0d3efe55": true, // 66edb415 bundle, sequence 1321
	"634d651301ebd167f40ab1245c37d6307673630a12a637c503e5282d7e1cd008": true, // 29e6ac6d bundle, sequence 1322
	"33ccdc94f746675bd0e56f20485b06ddd59df35f1e458a45a10f896de248837b": true, // 61c4ebcc bundle, sequence 1323
	"35812631c2343fa49d5f81795eec8d98a8f13c3464c7355698d1c34e4524c445": true, // 9221a306 bundle, sequence 1324
	"a5a4ae3f6d1489a5cadad2f67ed392f4ca42a2b38da187f0d1820451f5543035": true, // f10c1bef bundle, sequence 1325
	"a3a465bc26ca604b36107d3f482170151242e1533756e9a55b80e193c53ae623": true, // d627574d bundle, sequence 1326
	"8b5f7afb8cf2373ab81025a660b8899982ff066c0c4660063017a12489f26805": true, // 9690e0b7 bundle, sequence 1327
	"bf144db5cfb9e1cfa1cc6ba82ba899d4651317e6060c4861d34c9f9d4ff530b1": true, // e2d24d51 bundle, sequence 1328
	"0e032d63e79ccd02796a34a180a67c4f78ffbf5f27b879bd6b1bd0a2bf83d390": true, // c7d781c3 bundle, sequence 1329
	"8e82728b963e67a5a622c8c142e359aa54d22e769531d6b0717c1e195a7416a2": true, // 91bf48ac bundle, sequence 1330
	"8491b097b99a0e895fa0290a4ee024c988710192bc2e70a4e8db57146aecaade": true, // ace3a71b bundle, sequence 1331
	"24b6c143436caf4f4a4a9c9d02fbbb5487ed98efbadc0b4551900d6a6ea530b4": true, // e4473c94 bundle, sequence 1332
	"593a3bc1600857280e5003f2be0524245d537b12ed7000fd6131bb246f6018fb": true, // 8a368beb bundle, sequence 1333
	"08275be05b849e74edbf847a621a607a2aeec659a9c68781c80e6d5a0e9ae9af": true, // aaa78685 bundle, sequence 1334
	"9f1adf4755ea278b89e45f8696ae55854a50fdea29ef0d09b7f1641fd1d50205": true, // ad1a3d3b bundle, sequence 1335
	"8a09a0aac733e76ae3b3c2200f4d59de56da6f4dbe894dd74d9920edd712e295": true, // a7be50ef bundle, sequence 1336
	"f039123760baaf6d3c5544432c9cba235169971e26443a055a25c53d1b16df8e": true, // e650e8b3 bundle, sequence 1337
	"7c1440809d3f5896563e58f3a71ec78160014dbf8cbfd689afa70601f9602ef8": true, // 3dbfe75b bundle, sequence 1338
	"adae07245ce996432b6978e8ddc3c2ebc26e677228a026f0d62fced9a5f769aa": true, // 1c47d314 bundle, sequence 1339
	"2cd89823663535de2e2d57f6471d6d59b9cc82d2ea8333bbf7e0ce056a512541": true, // 2e974c2f bundle, sequence 1340
	"a7a627ca5a8130b383b80b317287126a82d9171af1cfd2d74003a03272af9704": true, // 7fae8dd8 bundle, sequence 1341
	"a66028fcf9eab7a4bff13bc8fcd8aacf5b7198445b61087b2bb9838bd0aa35b8": true, // a46a2c28 bundle, sequence 1342
	"fc1c612404c83811f1c95f645bfe45903b0ddc8eef17b05e17d1191d423f4d3a": true, // 9b5b1a85 bundle, sequence 1343
	"ebf9214b06649570d2aa407bd05a6265e25adb91f20a1a8dddac648e127eefe0": true, // 835ac679 bundle, sequence 1344
	"4213ebea7497e94cf34eae3a90962043990c75c122134fcb03fe57440003317f": true, // ba9bcb3e bundle, sequence 1345
	"cc92dd16a4e28cc44b3b12333eccd21c639c833dc8ef1c284383fdee00ff0f34": true, // 6e5b64c4 bundle, sequence 1346
	"c786d2a2a9ac4e0890fb819858954739bde8d8ba9aa794b130b8223c345c7df7": true, // d1046e8b bundle, sequence 1347
	"ff8c437fb3d6fa044f38547a73c59233cde78bcc11dd4dd1f42dc648eb142500": true, // 14140bda bundle, sequence 1348
	"d462ede4a41aa03b055645b2959828e2ef91528997229377db0d35d8da765332": true, // b6e77669 bundle, sequence 1349
	"fbb760c8f22e3d9c0fd2cd974d6857a5459420d480caf9eff1163c7e3f2c77c3": true, // be82db5f bundle, sequence 1350
	"552e02b605a21ee55bed518556b142d14268d9d2c9a59bc7df066d26a41690b6": true, // a3966404 bundle, sequence 1351
	"c7dc899313bbd552113907e6b242b0af1eb5e4f7b365446d8de50fe1651c225b": true, // 9a7d61f1 bundle, sequence 1352
	"39dc7861ead374cd3e73a9a3d69213362417e27d9573b79b7c5ac4acabb0eb7d": true, // 48f9551a bundle, sequence 1353
	"da3579d582177e5b92f5f46661878f7dbbe99160cefdad6686bb31969ddaab72": true, // da76e274 bundle, sequence 1354
	"f674086569a2de216fbe5fc5a7735df204bda8e97d3402f717f4109fad1364ff": true, // 88b55a9d bundle, sequence 1355
	"1ea91082e343c9dbdcebc8c09f1be37515d1844bb8a2f88050651210b580ecef": true, // b045fec3 bundle, sequence 1356
	"1ceefff0fd48e937adf27dde3d188bf9c74b056fabdc82aee2be2571db761f80": true, // ec239b46 bundle, sequence 1357
	"215b730af36326ca4904eba118ab4b3830a086ff9e04a50d06f6b2df40579987": true, // 33a4bf07 bundle, sequence 1358
	"42a7ce201034bd2aabd8bef1b18f93d29e1fdc5f65d51a210c0aff03e331e9a4": true, // f41f4ccf bundle, sequence 1359
	"bc733bb7aa93332ee21fb251235f38b43f36174c733a4ff05add337ea4047344": true, // e68bc552 bundle, sequence 1360
	"01cc4adbcb00a17bdd758dc355bdfd328e22e4ec2504661560fc97380533cdfb": true, // ba4549eb bundle, sequence 1361
	"7be2d267343abdfa827738d0135f2f267ad2e1fa3138b1c3a3925572f48b11b8": true, // 12ba8908 bundle, sequence 1362
	"52cdd4d90c68d3bddd1485de39083c4da4b6789e7c53430df5e637a0acc16895": true, // 94c132bd bundle, sequence 1363
	"e904125d3416a81e12bde8b26c6c91df1d2e658a511a2f6e70fa1ee42f87cca8": true, // 302d1dde bundle, sequence 1364
	"024673119648eeac673376cb8d32217ac00212ae7eef0de206ab4ef8a157abc0": true, // 07cbd3a4 bundle, sequence 1365
	"1a2be51a2a256836a27af6a1955ca80e94b57b09dcbfce3577579def49f82cdc": true, // 235888f0 bundle, sequence 1366
	"5c2a1e0b807708939e9bb2ec77eefdd1ac3d127d0e2d95da7b528eb47eae20eb": true, // dd3901f8 bundle, sequence 1367
	"a39a2ceba560e4b37edc6f90fe2d03daab4080c18f7954771157324746ef4f21": true, // 3bf7a966 bundle, sequence 1368
	"34a2f921cb57473b7555da506ba98b21b56cc7dd7306032925a73cc042e9c151": true, // 32c80b17 bundle, sequence 1369
	"25b3795652806a1683b2661d4795b4bf8c2235360f68abdf7b97f22ee51cc1ed": true, // 92202db5 bundle, sequence 1370
	"d739d03e802674c8996ab080484eb484bcfc0835f18ac04dd46a6974652352ec": true, // 6103ce39 bundle, sequence 1371
	"68deb4618c2798a9d6897f3144fdc859549894b5a254fb2edf62aabf3c87384f": true, // db2cd99d bundle, sequence 1372
	"002552adfcd5e436205dccf1c413178f8ed78bb8878cb33b61e4494737a9c14a": true, // 33ed542a bundle, sequence 1373
	"895654146eaf921f95156f6b7ff4538ccdf5717df727af3908fa5f08ea3ff5cf": true, // f2842bb8 bundle, sequence 1374
	"a1a6f8324fe6c4044dbdb085eb84396f8675a7bca306430826972b7161bd31a7": true, // a240d784 bundle, sequence 1375
	"a717b6e2b01639df1bfe91f953c88c1aeace6f72a8943168f06376a0fcd60448": true, // b44cfeba bundle, sequence 1376
	"b88eac0e71ed0d812b1df91d5c7dc95408b3374baa34b5abf87fe139e40a9eac": true, // 680d1204 bundle, sequence 1377
	"fc9b062f56f7ec0011c7103d7a2834b71f2bbb3e96231cc4d4735f3c6a0cd571": true, // abbbdb88 bundle, sequence 1378
	"377b43b93ece0a9228808c8900c6ca4fc0b5569e07d1e909dff78d009d36644a": true, // a2402f5f bundle, sequence 1379
	"fe3db34a94428c26851c4b581a68261bd548c384cccfca5283a959daac4c9d7e": true, // f2ee3f9e bundle, sequence 1380
	"aa78c4b161985bc5e551e1fbb6e7806ef4c38753f8c7e51e079fc06745e1abf2": true, // 71c441fb bundle, sequence 1381
	"7755ac2aa54fcd2cc1b4be38b55f0df5cdb45904d3110bab4ca3a815833a90a4": true, // 81ab0928 bundle, sequence 1382
	"4cc358bc895836efa46fa97186d65313b2684b657109909659be3c787585d076": true, // d1d74f2d bundle, sequence 1383
	"5ad85be4d89ebfefd889ea207eec3a876d327041695edabef117ea5131fefa24": true, // fbd12020 bundle, sequence 1384
	"ff3d41474bb627074287caca24022f93fd2beeda13cbab1607ca313643032504": true, // 1f26702e bundle, sequence 1385
	"28b333037e5993f3458d10732795f6f9f8c8e929053bd99253edb687f5c58afb": true, // a896886b bundle, sequence 1386
	"33fae3d6dfc2e661e55763522de7a998850266e72a2ebb559a4cd1cea239f331": true, // 0a968b2a bundle, sequence 1387
	"b36dfa00647bd92fb350c3b2db3157a287b37a5b07f1595a866228af78d58d6f": true, // a595e382 bundle, sequence 1388
	"795c47bae1e8140c5285284e928b4ea5c07b38277dc3f768177879f619226a77": true, // d26ac333 bundle, sequence 1389
	"edf7817db1b34912f425b2825d84843793c876fa12c15617144a6a478f152a8d": true, // c74bd7bc bundle, sequence 1390
	"ff3862f71a7f873aa48e1b95197d408403ffd0cb224709f8eee985489e3e4b6f": true, // 76f17722 bundle, sequence 1391
	"26eec6248104cf9d314744cb593034ffa25d53f4c4eaad16ee109353860a0e0f": true, // 6d48328f bundle, sequence 1392
	"82d20ed2f2c05f3256aa4dbc08c0e548edce9c0b3762462d3c665c6ec08cf894": true, // c0f29462 bundle, sequence 1393
	"b120cd9640d743cb1778019d80f66db167456de202daa6e8ecb490cabe0401d4": true, // aa6c34ce bundle, sequence 1394
	"764e5924ef2c26af93208763820ee9aa71c78d2dd55785c5efb5712433a54e13": true, // 6cc06a1c bundle, sequence 1395
	"42629d7caa7c6cb9c59c03c872d71daadafbbe8f7aac4ec9d97f39be43257adb": true, // 93e13618 bundle, sequence 1396
	"34746fb871d4b38d56aabb401f349e628b1de13131b971a56b41022c9b3bce63": true, // cad21189 bundle, sequence 1397
	"f9a70359c5d5eae92a07a3353e94a4031941db1eaa361aa6f02aa6db69417fc6": true, // 61b8a26a bundle, sequence 1398
	"c5e82ed1cedcc79cec762ed736997533b81b30129ca044113131146d355c4ac5": true, // e3d916c5 bundle, sequence 1399
	"71a0fc942666219c2157a88e97581bf3d334f2f5683a7678a9fa33031254073e": true, // ab9fdd56 bundle, sequence 1400
	"c37549b1242b47748972793ef8b27b280630ad44a0f72a715d655f14b88c34f2": true, // 9d614524 bundle, sequence 1401
	"6366e11d030abc9b3e6b7c159a4c3e4ef45ca6bcfa96c53dc0e8acb77581ef63": true, // 3be19f03 bundle, sequence 1402
	"75c441707bdbf859a27fa5403d9c2382a63ef194afa989fcbef72eea1798c143": true, // 4d4c3212 bundle, sequence 1403
	"1d4228ef9464debb26204e1f5bd9a0b3256dc1d64baff5aef7ac2abc9c49aa0d": true, // b23264d6 bundle, sequence 1404
	"ce0389a7d19e6d4d2fda5122fc166241ac7384a80523f005fdb5425d0bf64a09": true, // 548bf843 bundle, sequence 1405
	"02e130019f713f514f4332016f9ccc13906f6728ebb4cecf19be26e5bfae3bfc": true, // 5cf7b9e7 receipt, sequence 1406
	"ab440ccd8ae5da2891cf75084e69dc02129f378bd8608b450a02a0a13bcc9c50": true, // 92579523 receipt, sequence 1407
	"c12f984f05b4accef8a9688f908090834b4147ed2678426deaee6b77d8db4406": true, // b783c6d1 bundle, sequence 1408
	"3ce320e0c41e9852fa5467db614ad9f2d8665a8503e96c05fcc466783132e6df": true, // 9c04ed1c bundle, sequence 1409
	"0542a21da0f125a34fcc0c337f9500fd8e5f8970682586b1d593deda47e63a49": true, // d3c3753f bundle, sequence 1410
	"a28e50e1b85827c6f8b73a5e03207e89adfa6d8e87c5539234ca939801b125a9": true, // 428ed6a2 bundle, sequence 1411
	"e42ddd83715f44ee17e695bc2032a427d0126678e489aca34eac6b6aee417807": true, // 452c94d3 bundle, sequence 1412
	"3c5c2cd3cba17593d1992cdda62630a4245eb97b5175175f79146871cd1a914a": true, // 43261345 bundle, sequence 1413
	"281bf2fd9147c55120184ef05ca971f4615d8a57d4c30a81f23dff336f89a9bf": true, // 18c56773 bundle, sequence 1414
	"c9b1fea03dd3503722186081fe1315f4ab4550db3465180533ea6e3e375e3ab7": true, // 81c91596 bundle, sequence 1415
	"787bcd72622baf996298c415159cedbbfb3766c8fe725e2e0da837610841a6d6": true, // 3332ef35 bundle, sequence 1416
	"82ea885825c2600190e05693630c867a9c389971ae14ad9d20c0309b86d44bb3": true, // b3992d02 bundle, sequence 1417
	"ba45a16b6271ca0ae62ad0358f9c79c24161ef2a6a711804065c9027532d90c5": true, // 249718f2 bundle, sequence 1418
	"2bc06db0aaf862c40a0bc12bbff72568730c6da7ca7d6689f8af721072ad3475": true, // ae97cc33 bundle, sequence 1419
	"edd411b42ee2579264f17e54a080f0204206db8c8fb116c63c840237537c4d02": true, // 12eb12e4 bundle, sequence 1420
	"9c06815ee9e5502582edaea4ef4bbf260e0de0a8ebd981eb805bd11884cabc84": true, // 61f7f6b2 bundle, sequence 1421
	"7b921797a40702448c5c8515a3b78eecb7b7bd95ba5115c4244ad21b55a99750": true, // 482dc545 bundle, sequence 1422
	"77a3f48fa552ca07f34affc04095f3bce4d377223b953b1c62a484fe3ef9ab8c": true, // 2a81baf0 bundle, sequence 1423
	"d391fd4f1e47eeac676fbc77c9171f2d5835af97d28442126bbb125d4e84253e": true, // 741aa0d2 bundle, sequence 1424
	"a539efeb16c1c21d1da6f24fd12275fa9563cd7d96a2d185477c060ad425081e": true, // 26b9789b receipt, sequence 1426
	"f374960aa57d341e4981089cd49958345c5f82b7253ac9b58f60148185ff1ab3": true, // df499461 receipt, sequence 1439
	"a61c7f525bbb37f3f276368669935ff5e70d7636801ccf0f80bd3f87a0bae3f7": true, // 4ef3fbd2 receipt, sequence 1440
	"611b8f992be17d78c5d67cadd7f5353671ac176a4bedbcfe63d2f994da5735f7": true, // 153fb20c bundle, sequence 1441
	"dd28e463eb739b29b1884c560d187cfbed8d456379071df08d4e13e64625bea8": true, // 791f9435 bundle, sequence 1442
	"c5f07dcd86348db44f1126bf8f25bb8a6396803ea8ea7448224f4424a24ad948": true, // 4343de39 bundle, sequence 1443
	"89b21ad684c7b3dcaac98ac531973c281eefc513743e39afeaf2d2bb4b57f1bb": true, // 65b6a086 bundle, sequence 1444
	"15d023e3e05cdc278ba569e58358d474aa3e1afd5edaed161c032289d5508bb2": true, // a2b48bf7 bundle, sequence 1445
	"d82b69744f28a493df62b9f78b7d7ee1534fd1104cf5cd9601d8002c125d4356": true, // 1668b5fd bundle, sequence 1446
	"2eeba8cb35fba225d947dee29da8e68ed67119d0854c4fbe484601b161ca510f": true, // 6a6e13dc bundle, sequence 1447
	"70706a96b520a014b4739d39b7dc165d53e8a19adf0d73f0654dbabf2cad642d": true, // dded3215 bundle, sequence 1448
	"83dc410c1675de7bc49b50630c3f43697b14c1e82f2e20d842481e9880d1c6b3": true, // 891101b5 bundle, sequence 1449
	"9d420b1972b58917e7543b5ae35925e6e62e69803d4590bc18e98f0e7b119eaa": true, // d91755f3 bundle, sequence 1450
	"0ae4f4919bb0e62f0bb6945fe73a10b6976f97a0fd3c4863db50fd7522520f37": true, // 9cecf97e bundle, sequence 1451
	"8f58b814cd645abb50f883e464a622fd42d2c82106a1a22a15d91272883b54e5": true, // 62ec4369 bundle, sequence 1452
	"8ae450b341e6f8be03175a16fc15eb3aa2acb118bfa9579e9a3924cc0c7029c0": true, // c1244fc9 bundle, sequence 1453
	"1e5145eeb84dbeba5448d202fed00b14727d4000328afb7b14669e02bf418d6d": true, // 4433c005 bundle, sequence 1454
	"ae6d936a08e31f8df58770f306c65737ecb6b11ee56e911df43c4c6663a703d5": true, // ff1657d5 bundle, sequence 1455
	"d768ee2cb08b7cbba4681ea16b874ac92379242d8f73657e50777d0fadd3f787": true, // 3cd5dc4a bundle, sequence 1456
	"e5d19a5cafdaa43f4d28bc9bdec0776aeeb1944d7d486a5c853b22218d3c0c03": true, // 7db4ee60 bundle, sequence 1457
	"80f48555236cb576a3e0246242d48a74fcbe1b68485a4c75760885d4d0ce1f2c": true, // 6c11ec06 bundle, sequence 1458
	"b71629b7e858ac581e3aa057094f4fe810397709aa058825b22dc1a391e0937c": true, // 4e5ff5b6 receipt, sequence 1460
	"fe67199b24d10d39af661b3d5f2a2d89300999d31dbb030f90fea8b0ab55e815": true, // 52da731c bundle, sequence 1465
	// Added in v0.43.1: the other 147 copies the hosted service then served,
	// read from its backup as it was at 21:01:30 UTC, before the first logged
	// statement.
	"f60b960068cc0762d82db97edb059d156f1530ef61e11618297b424fe525fbb9": true, // 86f6d495 bundle, sequence 1185
	"ded0ef74f26abf43b8e69bc0feff3dc6bb51f6cd2b8f28d6b3b447009a859937": true, // fdca58a2 bundle, sequence 1186
	"e3ea33f77fa936e5af32ff8efafc65aeaa30feb42141537693adb89874ab7a1d": true, // 2ffb0053 bundle, sequence 1187
	"ad7b64b0e2873a16453a1b968155f6309e78fc018671d9d2d56865fe8ee357b3": true, // 17a9a3a0 bundle, sequence 1188
	"cef0deb1a702f825e1abff8bff3f68840b34aed15ba758de8b2966db547ef8fe": true, // 118c8603 bundle, sequence 1189
	"fd293fa53af8b95298aec7efc13eee74837fc4b79059330b3157f1fbcdca18f2": true, // 87b7b73a bundle, sequence 1190
	"7eb36188d786ef0b3e0ef396cbb634760ae15cc9e328ebbf9045c353172e27f8": true, // 9069f7f9 bundle, sequence 1191
	"9b70884623d942f8dbeaaf7006df0c462839b3119dbc8198c8e6168a8d545fc1": true, // 2c4f2928 bundle, sequence 1192
	"539b5b178379a191e840b1de2055f72fa6561b54a0efcb1c872b825f2f0442ff": true, // d14fa88e bundle, sequence 1193
	"3ad8296cf1944c6798fffd6294f235e59fc444380c10d2b6dd310a7c6fe7f83d": true, // a91cc062 bundle, sequence 1194
	"86fea2080272b30f4f8f977199a95bc5fbeff45347dcaee8c8936fcc1d9e71fc": true, // 037f3b66 bundle, sequence 1195
	"bd4ae3071a29eb9ea7ca3e0e115b9ab0bc2afdf91707bda6965c841aee0e50a1": true, // 5fe6004d bundle, sequence 1196
	"33313754f55177fe9905bfd896d0f6919583ed5e5413661af158c92298569861": true, // 4a5c3e6b bundle, sequence 1197
	"713e8dd629cdaeffca2bd268be59cc06bc0cebbeb5a4ab2d26872a90e82b8177": true, // fc1adc64 bundle, sequence 1198
	"85af5132079a227f5343f500f6e5004d46111f6c8c745b748bc543d77a5f1f38": true, // 5e405108 bundle, sequence 1199
	"5780af30d79a346848bbba61c511610695dcbf462edec81bc9124a781cadc119": true, // b0f29968 bundle, sequence 1200
	"e2b5fda75c33abc1d9f27950c29bc2b93d3fac4824c8f8fed714efa110e2281d": true, // 5f6b4c2a bundle, sequence 1201
	"1f80920e1d4b6e72e5eb53847bc3143c4ccc477d2bb6c6a7892f2e5f8445676b": true, // 3727f452 bundle, sequence 1202
	"0287141f9ba8924be175f7ab4c537d22ba3121416c8dc122fcbaf75c1baba735": true, // 3d62eec5 bundle, sequence 1203
	"99e457d8fce11a62b60aabd3d3db15a61912e08f2dcb4f65db7170a93ff704ec": true, // 32c5b920 bundle, sequence 1204
	"d26013c463544c1980d9c60481d5657ec32b7eb1eb0a2ccb5b1dac44eab9f95b": true, // 67614af6 bundle, sequence 1205
	"bae65af46c23ac5f58281b22bc4a4a0fea3494f58c414f41e21be6cb0b0b2318": true, // 70d05973 bundle, sequence 1206
	"93e2a5736b1b1a4aa1b2fac79f45454ee67df7dfc5441cd9f7f432b807aefabf": true, // 349e6e49 bundle, sequence 1207
	"3c6d2f1e0059edf25d2a11195abf95322f7d7af6d4c52c7df66c737b9bd7e97f": true, // 0bba20bf bundle, sequence 1208
	"e3092eaac6ef90da524ef8003493c6d98b15a77a252b2889e0f50d7a670ebc11": true, // 864cc687 bundle, sequence 1209
	"a998a64411d3607c91841b15801fbe993162f7c87b1c843a881cb255a8a23a5d": true, // e6359e7e bundle, sequence 1210
	"5423fb26852d0d1215bd28920a99ab8434d0ab2a3aaa1ee186ea2a06e09ca4d4": true, // 1c8f5019 bundle, sequence 1211
	"3d4fe0474db8c306e1dbfcd6a13ad57d3faf4bf46ccfd3198f1ce20c5cdee816": true, // 5ecc3428 bundle, sequence 1212
	"a21b05c1a9f5c1e989cc73761e79cc02ae5f12a75b318a8dffcff1a6ecdfedd7": true, // 6d46de7c bundle, sequence 1213
	"edb3621dc788df90897615f7285cb1c222c5793c1c615642929e2c5c926d9f0f": true, // aa542963 bundle, sequence 1214
	"41ce09c2455c2ed86082a40e07ea954a148840420f9ef510cebe5c600fdd9d64": true, // 876def1c bundle, sequence 1215
	"865f0a87783156cc8dddd46e514cb8abd48f1a5187304597522f355e1606ce40": true, // 46cf3fc4 bundle, sequence 1216
	"402e8349a510cac05f69baddd436382be93065364fa043c8e3814c31b6f4bc2b": true, // e6774085 bundle, sequence 1217
	"717635cb4ddf78ee7086b9942ae5a04287933609853f7d3e68c3870a19b26aa3": true, // 4265e145 bundle, sequence 1218
	"92cfccf38cfcd3b39d3b028a5576d929941b2d0c5e6f30ed09964dd252ddbccb": true, // 9acaa58c bundle, sequence 1219
	"857b70da672f824eb6608a30230f64d7e657ab3c263a2cb08a23a7394887d99c": true, // 8a5bebd9 bundle, sequence 1220
	"9385602a700c0253571bf46692ef77bbb43d340872caee52cd7b6b8c6d2a2221": true, // edc64c80 bundle, sequence 1221
	"d4b203bfb1546a323f42a6678851fa284527575b5872704f41ab9c2cc7883254": true, // 247e1cfa bundle, sequence 1222
	"3ce8c70e7322fa9445c7ca2ad2e46caf31f3e9ae38f9ee8024d325587e9664d3": true, // 8bcabc78 bundle, sequence 1223
	"1f507bf126b1876c27c3d4e9133e7294cb732644c7d2cefa745805d8cf77d88d": true, // f3cc7d3f bundle, sequence 1224
	"c72263e680b70d2ef3efe0910cbca5e00062902350917da69b6df59a6c00a2ef": true, // 7876c2de bundle, sequence 1225
	"2275ac4cfd775d5310d990a56d0d5684e90d625a3a877c5da88437bb250f6b9e": true, // d972e3c8 bundle, sequence 1226
	"e1e78953b218a6a63528400d0c85f898adc7ada605712529b415fd1cf90aaff0": true, // 8a6178a5 bundle, sequence 1227
	"d987beb504f2b8bd155a309e4ffb582be455cc4f37e5e6ad939bbb44a2aaf69d": true, // 5dc176b3 bundle, sequence 1228
	"fa03f1a81b66690fa87aa56b2236d5025d3325c0d0b8392b86c8290a5c461ba7": true, // 4d40e149 bundle, sequence 1229
	"ef8397bfc8f9bde2f9ba404d1212ee6e6b5d4ae16316a9f1b4b7d159e0f114c3": true, // c0e84cfc bundle, sequence 1230
	"eb1553d274c7e9ab1cc2f9582d5599e6d3b3384392d4b2278d90ff04a506c400": true, // 5dc5c85f bundle, sequence 1231
	"acbdcaaa88f950ad89da68427f6a3c76cd54a1e6f6595fc13b247d391d91e135": true, // 2fba902c bundle, sequence 1232
	"95aa04c2f39141e38f2d422dfa512ff38b4660ae1dfcaa2a4d951f0fe4b8c85f": true, // c3653fbf bundle, sequence 1233
	"fb3249cf49d7eb54b4688a802cae82e74823930a85898a89bf02a9c3e1ce6183": true, // 6158d0e9 bundle, sequence 1234
	"4327459383e25333aac8fee0ae7f3e6c3c19b3f0ac079055e041f3b38c628903": true, // 2317249b bundle, sequence 1235
	"224d6c542e8731ad23d1305e3f94dc4054490c77e7ae195acd62fb85a3665610": true, // c90353cc bundle, sequence 1236
	"c426cbfb2cbf1005995ffda3a37f034f23a7b0c21a3971ec56b91f1f51dc28af": true, // d59ba0d6 bundle, sequence 1237
	"5d89b23168c0501be879d6e5a45424ae609af2a37bbe189d8112b2091116189a": true, // 658b3ae2 bundle, sequence 1238
	"857ae2b413d9f36c21e8cc27c519ce3033fb3d37ba070c19124554482418c3fd": true, // eb7eb3fc bundle, sequence 1239
	"a2bffcf60f9b4d90d1f05bcd7d3b341a1684014c49bc27352f3816f91fc6e761": true, // 062f3aa2 bundle, sequence 1240
	"d96887c0b94cca5bc1a2476803f0fa46df334a57b21d76c98bdb108e629d7325": true, // 43da1d25 bundle, sequence 1241
	"0cf67756c0469897a642464800488e6f013300ee650de7f55199c1b33a821657": true, // ad5df55d bundle, sequence 1242
	"3e606e79fb86edb39a176a89200f2143feb0d86c67692cd2836bbc410071cd31": true, // 04eca6cd bundle, sequence 1243
	"fafde23a13f81ff219d1bc3b9b3a252341b9af51b706d813a4eb6a87a3136b2b": true, // 18b312d5 bundle, sequence 1244
	"a517d854ecafb6434e07014e812c260792f848b8bbcef165b6950dab9f0a5638": true, // 92a3385e bundle, sequence 1245
	"38fed48618e928594fdc6a727e3baca8927ac23c2d390ab1de86e6dd070a6120": true, // 4d1d9ce9 bundle, sequence 1246
	"8813ae310b03356eac0355f50f9912fc958e9a99809d2e084768af612ba8ad1b": true, // f93b4edc bundle, sequence 1247
	"904783ce279366049c399a191aaf6b454af0918c5de6b69657a79ff0d4fd66ec": true, // 13b0d3ad bundle, sequence 1248
	"5a53908f2d0c8d959a66416e68ff82e6a1c119466b61febe2a2f2633762576dd": true, // 0d73fa8a bundle, sequence 1249
	"2e3a42d2e6c7deeed301d873f3d43d66480992fee171e577f0aab52ef8db5006": true, // c70ec425 bundle, sequence 1250
	"8552c82cdd2fc9a12f36ee484c075be4ad9b1e17a3d264395313fe698d3f62f6": true, // e0246ece bundle, sequence 1251
	"194476cf5366ec1ab57e785da463207468c70dff87e94ad8deac6f38a59d2a36": true, // a9c251e4 bundle, sequence 1252
	"5cc362ee0059c9b2a36754f9aa0db9213f4634baf202d3712c8d93212ee9fa87": true, // 5e157e3f bundle, sequence 1253
	"086343619ef36bf5c0ccd1261b2491224a6b323f27885790c5a3f38eadb0bf97": true, // 7de992ea bundle, sequence 1254
	"895e272d50d6fc1872ce4b4536bc3167b2b46c4a362d02a90a8f98d72d76e21f": true, // dbaf48b3 bundle, sequence 1255
	"3643049ca600e369ffc490026b61144b45b5b0bf43dc4d790ca74fa959b30f38": true, // fd7824b1 bundle, sequence 1256
	"c2ec35a6e1158a2ac52410f0ad555f19af7759704af3d8d7ef5ed41e6e9e2ec2": true, // be4e9905 bundle, sequence 1257
	"b21dd30bd7b7e96be8e852a9f105fb57aec41b547e8df44b6e154d0aed46bf82": true, // 84c43e64 bundle, sequence 1258
	"6fffd3f77a57d111d899042c2b8ec1fa2e2cbea206962ce58dfcae524dd52a29": true, // 81ce8b88 bundle, sequence 1259
	"18f9b8c26e89fe4d485b2828c307dcf96465dec2e4388ec1c110aeb78b4385fd": true, // 3a5de45d bundle, sequence 1260
	"b70f53f5ba700250e871bb5d4ea8645a0c3e0c8f11b3b90f80f1c6e20502cfb6": true, // bb26463d bundle, sequence 1261
	"0760b7783aab298e914e5ce24f65e37ebd082c86ebca259de82c81bed5b09198": true, // 5e486b91 bundle, sequence 1262
	"94bcde80b6ccfe7e87b77a0aecaf3ee17fc9e84e034fe39d09d0f5e89d1a7b47": true, // b65c38e8 bundle, sequence 1263
	"c8a35fb4424e52aeb10485c72b89564f463e0a4e8b73e3b8ebd644b89ae1cd3e": true, // 251865e1 bundle, sequence 1264
	"2c7127620bed925a857cb09b6a32d7c9b59d5e5f6900e3e81c72c8feacfe5b9d": true, // 5b513ac7 bundle, sequence 1265
	"989c0b5c7a1e9e188c92c23c306df2f889819a2062eb1c762377e19fdb29d98c": true, // b63bb259 bundle, sequence 1266
	"fbe41e785a4236e46f6ea093c0ca503bb9a34611d823acc8f4b3eed47762fbfc": true, // 87a84fb5 bundle, sequence 1267
	"a54bf5bb5367d49dbe8e5c24e97cfa40c64569ce58eb1bb537cd4009793a15c1": true, // 80ee58fa bundle, sequence 1268
	"f0d820bacdf0777b311788964cd3a769650751c862bed59dd837ed1ecd8df6e3": true, // a79e8713 bundle, sequence 1269
	"81b3d5ab265977f4a56e1564d1bb5d073cc15a281d9e5023077a7c16e7757745": true, // e9fe91de bundle, sequence 1270
	"119b0a1e290f711cf93f27095c9e2cbf3acdea6f60e11b616a3f1a58b2888c7e": true, // 91761933 bundle, sequence 1271
	"37e735d2c06a2b4407057ee7b018be348d70354196472950be190b634f329d1c": true, // 30314454 bundle, sequence 1272
	"81888ff171c09f8a414ac1d56aa673982d8d1bddd61137138eddb6ab09dfe3e3": true, // 979bc613 bundle, sequence 1273
	"d8948bc75a67ba2fbf66319ed1fe4aba57f8a3ad5c9b1ebc376502355291ad46": true, // c6a08868 bundle, sequence 1274
	"8ded5146d9c53aabe28e41d877b70c322536e04ac43fc33408c0cf791ef8f028": true, // c614d503 bundle, sequence 1275
	"44a568f558e4e9efbe3a3e642044775d806aa5efef9c1181b68abdbbf9478d8b": true, // cc4b5869 receipt, sequence 1276
	"01a65e7d77ca0e318f37b1b5630762f147cd5fdc8b513c9bc6ecf72578633c02": true, // 0ccc6f0e receipt, sequence 1277
	"63a6ea594261982e7e196183f96bf9586dd7679136e66a61d06974301ba7b744": true, // bb53dfe5 bundle, sequence 1278
	"559935ca2c5afa461347c3c2c419d0809f306e3c8b32b947a208a9c2d4204f1e": true, // c25776af bundle, sequence 1279
	"49cbfaa7c2885a0c3152e005e35e173ecbc3e40154ab69b824411fc2405d2d9e": true, // cf6d18f4 bundle, sequence 1280
	"181f7254bbcfd494dc3e405b5ef3a40befae699d478ebe809163a73f818d7a61": true, // 61ef6b75 bundle, sequence 1281
	"ed03336567dd22d100ff20ef6ce7c0c582bfc1621a0a7fef8307450da550f7fd": true, // ca4951d3 bundle, sequence 1282
	"9b46543f9708f2ff7a01ee76a57a2cf1e3b812f37fd22591dfe10c678cdd404b": true, // 04e4a33f bundle, sequence 1283
	"7d4ab630bbace311dd17855e486d2d116f3309e76181cfe9ec8f8ca801a1656c": true, // 7ca55b1c bundle, sequence 1284
	"dfddc082bb3d0d7e12811d50289761563cbb78ebcfc4e0a2e77b5898f5aac2b6": true, // 6ae663c9 bundle, sequence 1285
	"1fb7a7a8d5f0e063a4b184cf56d2f48dc4f62a77de488c6cdf0f2e431e44904f": true, // 1827c6fa bundle, sequence 1286
	"c1836dc90a3845d7ae5b31676219b345aa71b9187dcfe0a4e706d6e545b9c52d": true, // a753a30b bundle, sequence 1287
	"1d4a6a985efc694cd0ffbaeeb2e35931767b4050ad29e10bce220217f7dc1ff0": true, // f65a1e9e bundle, sequence 1288
	"8d87e42c5b2cd2b7ab3edd3f328e798cf79f629089672e061bd0d62fff0c6fe6": true, // ae5665a1 bundle, sequence 1289
	"307262e27d5803560ae85b11cc50d0331a18ca87c1cfc43b47c42bbdaf29c1ae": true, // fff585c7 bundle, sequence 1290
	"0dca1b9d3c45260c9f99ac083e4cda0c41bdeb24db4c5760f27c65ebd3864f9d": true, // 4345421c bundle, sequence 1291
	"4a17e407a35f502f49be77ab52581b2574d35db8699db2c2c083843a946d29c0": true, // 2168c85c bundle, sequence 1292
	"317dff86b793d452fba8c938ce653b885f305e8f97b0fb84a860de3d4d7fe4f4": true, // 02c63382 bundle, sequence 1293
	"ac9fef683ac5d5ecb0544ab01a5e78b2e961b279e9c8fbfa591016e0f4080cc5": true, // c4e04629 bundle, sequence 1294
	"77e3cc23bdf6fdd106a737957ea71f4302ecc86ebc5123656061bd8e7397af43": true, // e5b9f164 bundle, sequence 1295
	"73276b5a70ae51c2026942482bb37795ca59a0b6fdeefab8cad1f555a628d3be": true, // b6bb588f receipt, sequence 1296
	"0a8921fbc0c4e28a6d1f40ef28ea4d88c57afd61428f0143057ba29c9623b899": true, // a47b6f09 bundle, sequence 1297
	"1efa105a6f725756bd74188c0e00404d70ed91007d8ca518694ef5da4bb2ab39": true, // 9ea123bb bundle, sequence 1298
	"f90fa4c7467c3903c5f296415354b6b7f62b07d1bf90d82d4ba12598cefd68ec": true, // a5547462 bundle, sequence 1299
	"d18df48ccf08364970a1d54ab9579d366b784f2a7f4ce887f6ecd7fce770b4f2": true, // cc8dd5c8 bundle, sequence 1300
	"12677cc64f6f0f1dc7765e66e2cf064f2f10daace64133832357c884600aa7da": true, // 873f9cf5 bundle, sequence 1301
	"a79c0624fe472d32423a9c359b1addc13b53db922fb7dbfddddec89a972eb437": true, // 72648711 bundle, sequence 1302
	"8b9e4a238bb300b90ae6350d953b172160ac66f34cc47adc11becb269e8b43c2": true, // 01303385 bundle, sequence 1303
	"86b6e43b277c3e36103ee726ad5dee9001ec5d56e5201051c8074a60cb726c4c": true, // 5ef74249 bundle, sequence 1304
	"25a68f0c0466924be88d0b20daf7f41bd6276cc16ed3508d0dc4e5a7287bd862": true, // 9632c731 bundle, sequence 1305
	"5530a6e9c4a78de4da5e5dcfcc80ae514ce852c79141faa00b63ea5fd92142bd": true, // 9cb12cdd bundle, sequence 1306
	"39f800c572c2f4d4d55f87feb81d93c97ee3bafa5dd231bcc45e54b42849f99d": true, // 6c797d41 bundle, sequence 1307
	"465162c89dcb23336e02661aaea74859459a6067aee7995346d108712f63a2da": true, // ddab596f bundle, sequence 1308
	"0a481ba061a3500ee1d8c9fb417aae0c953cdde688bee25b2a512eb7c4ca9ae0": true, // cd508cbc receipt, sequence 1309
	"3cfd2cf67f1ce0c4bc1101dd8272b0aa457894c93899d2657ab6eddbb9b468ce": true, // 3bd9f362 bundle, sequence 1310
	"378528fcf626c9109fb18c44f9846bf37fa340bf11be85014b4edc840a790b85": true, // aeedef5f bundle, sequence 1311
	"ab1fb1419f71a019201f984720fd1f629ff43e9f1fce0bf6f600ebc5bdefe262": true, // 7ce1b31f bundle, sequence 1312
	"d7df3e7590a79b11d2d36c95c68915e112f6cf45a4f7a5a2c81f01222b7c9e66": true, // 61fa8494 bundle, sequence 1313
	"8c083cc9b26224952d2d4f178ff10de490a2d06eb63cbe75d90e21dce8a2e03b": true, // b4f10e71 bundle, sequence 1314
	"a4ce35ce3a396f4af420ae4489a7c575ec45ade35c469f79409a39b7b76b4673": true, // 5f8fd5e9 bundle, sequence 1315
	"2dc898cc89e995da7dd6b4318cfbb67d889710e3a0660b1c7b74d4796bbc44ab": true, // 6fb4cc77 bundle, sequence 1425
	"4df73034a933bc2d7ea7ff5ba2ce27093b9a1814fb774c1aa394abcf6f607fc5": true, // a19b7247 bundle, sequence 1427
	"d655c8aa844d7d04ce13b188ca264704c80a490ba2dd7b1c9b6a513516054368": true, // 5d945edd bundle, sequence 1428
	"dda79c14c5d86319c6b5a0f687f33c3d50beffb502aadd9e966a5a3617b32d7e": true, // 232db9df bundle, sequence 1429
	"1cee34e1d127863ee0c3a5b9e54a5ca9641a79981f0ef8e6763bf32458aea662": true, // 6339dcc5 bundle, sequence 1430
	"d3a31f9821009511b3157adcf154f823ac96c193d58226bedb579c867b7429dd": true, // e9a2c233 bundle, sequence 1431
	"bc1efe27b1c975c44c46ff761096bf9a2d78eb959899b57f8d9dd5e99716a3e5": true, // 0d337efb bundle, sequence 1432
	"05628514c616a1285b0501f7208f98f55e89a2090df8445234756e2204716ecb": true, // 9a64d672 bundle, sequence 1433
	"fcf42d4574e5fc537ac71eaded1fd1e017f98e4ed615dd9a546c33f1d47607ed": true, // 90f78b51 bundle, sequence 1434
	"1488e5d8b3e85a142d89c5a872e3883fd931ffabe0241a988c5321282ab107b0": true, // aea3a9ca bundle, sequence 1435
	"dce0a4e2ef8c4140fc0aae97668c5389c8465c987dd050aa1c9bed386892ffce": true, // 73bf671e bundle, sequence 1436
	"9956a7801f8315a5e11425e5bdfbf2a610485e05d6fc18c63db2bea1645c6b4f": true, // c43f0e28 bundle, sequence 1437
	"38d3f064ace39d68e6c380acda52d5ae70c4552c02311e88947cec2c607cd802": true, // e28f8601 bundle, sequence 1438
	"4fb111a52f609c0f37ecf5c0480b2a80f20b108aa847668528644e5bfae73b46": true, // abbb3990 bundle, sequence 1459
	"3bce2e5d74bff5b42adece4a11c78a52ca2cb73cb7bfdd5ec6352d1bdfc30011": true, // 4c423b79 bundle, sequence 1461
	"c2644e48b2a7f37bcf042c92ccdd735a5159f2d5b3f10a7fee13e468442f9a0b": true, // de416bce bundle, sequence 1462
}
