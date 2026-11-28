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
// The 132 statements the hosted service served before statements were
// logged (read from it on November 28, 2026, the 131 hardware demo links and
// run 284's link) are accepted without an entry, only by their SHA-256 below,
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

// copyStatementsBeforeLog are the SHA-256 values of the statements the hosted
// service served before statements were logged, read from its public links
// on November 28, 2026: the hardware demo's 131 links and run 284's link. The
// list never grows.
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
}
