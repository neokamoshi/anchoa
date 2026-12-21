// Copyright (c) 2026 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying file COPYING.
//
// ANCHOA anchor scripts: recognition, policy budget and the shipped vectors.
// Vectors come from pull/vectors/ (reference seed, four wallets).

#include <test/util/setup_common.h>
#include <policy/policy.h>
#include <script/script.h>
#include <script/solver.h>
#include <util/strencodings.h>
#include <boost/test/unit_test.hpp>

namespace {

// Helpers below that Core does not export yet (they are part of this PR's test
// scaffolding): ReadVectorFile(name) reads test/data/anchor_<name>.hex,
// HashPrefix(digest, hex16) compares the first 8 bytes, ToStack(script) is the
// scriptSig -> stack conversion, PushInt(n) is a minimal CScriptNum push.

const std::string ANCHOA_BEACON = "ANCHOA1";
constexpr uint32_t ANCHOA_M = 35'791'291;          // 1 + 2*3^2*5*17*149*157
constexpr uint32_t ANCHOA_DELTA = 11'958'875;     // n_secp256k1 mod m
constexpr uint32_t ANCHOA_TARGET = 1'085'697'605; // DELTA + 30*m

CScript AnchorMeta()
{
    std::vector<unsigned char> meta;
    meta.insert(meta.end(), ANCHOA_BEACON.begin(), ANCHOA_BEACON.end());
    for (uint32_t v : {ANCHOA_M, ANCHOA_DELTA, ANCHOA_TARGET}) {
        meta.push_back(v & 0xff);
        meta.push_back((v >> 8) & 0xff);
        meta.push_back((v >> 16) & 0xff);
        meta.push_back((v >> 24) & 0xff);
    }
    return CScript(meta.begin(), meta.end());
}

CScript AnchorTail() { return CScript() << OP_CHECKSEQUENCEVERIFY << OP_1; }

BOOST_FIXTURE_TEST_CASE(anchor_recognition, BasicTestingSetup)
{
    std::vector<unsigned char> solutions;

    CScript good = AnchorMeta() << OP_1 << OP_IF << PushInt(1) << OP_ADD << OP_ENDIF << AnchorTail();
    BOOST_CHECK_EQUAL(Solver(good, solutions), TxoutType::ANCHOA_ANCHOR);
    BOOST_CHECK(solutions.empty());                       // nothing to solve for
    BOOST_CHECK_EQUAL(GetTxnOutputType(TxoutType::ANCHOA_ANCHOR), "anchoa_anchor");

    BOOST_CHECK_EQUAL(Solver(CScript() << std::vector<unsigned char>(12, 7) << AnchorTail(), solutions),
                      TxoutType::NONSTANDARD);             // beacon missing
    BOOST_CHECK_EQUAL(Solver(AnchorMeta() << std::vector<unsigned char>(11, 1) << AnchorTail(), solutions),
                      TxoutType::NONSTANDARD);             // constant push too short
    BOOST_CHECK_EQUAL(Solver(AnchorMeta() << std::vector<unsigned char>(12, 9) << AnchorTail(), solutions),
                      TxoutType::NONSTANDARD);             // wrong constants
    BOOST_CHECK_EQUAL(Solver(AnchorMeta() << OP_0, solutions), TxoutType::NONSTANDARD);
    BOOST_CHECK_EQUAL(Solver(AnchorMeta() << OP_CHECKSEQUENCEVERIFY, solutions), TxoutType::NONSTANDARD);

    // controls keep their classification
    CScript pkh = GetScriptForPubKeyHash(PKHash());
    BOOST_CHECK_EQUAL(Solver(pkh, solutions), TxoutType::PUBKEYHASH);
}

BOOST_FIXTURE_TEST_CASE(anchor_policy_budget, BasicTestingSetup)
{
    BOOST_CHECK_EQUAL(MAX_ANCHOA_ANCHOR_SIZE, 4096u);
    BOOST_CHECK_EQUAL(MAX_ANCHOA_ANCHORS_PER_TX, 8u);
    BOOST_CHECK_LE(MAX_ANCHOA_ANCHOR_SIZE, MAX_SCRIPT_SIZE);
}

BOOST_FIXTURE_TEST_CASE(anchor_shipped_vectors, BasicTestingSetup)
{
    // (file, bytes, opcodes, sha256 prefix) — pull/vectors/vectors.json
    static const struct {
        const char *name; unsigned bytes; unsigned opcodes; const char *sha16;
    } VECTORS[] = {
        {"script_w0", 3669, 199, "3cc6dd44567bd859"},
        {"script_w1", 3673, 199, "b91d92ebbb72ca9c"},
        {"script_w2", 3666, 199, "7539c9c16bb6cd95"},
        {"script_w3", 3672, 199, "8d10e68a64c8912b"},
    };
    for (const auto &v : VECTORS) {
        const std::string hex = ReadVectorFile(v.name);          // test/data/anchor_<name>.hex
        CScript spk(ParseHex(hex));
        BOOST_CHECK_EQUAL(spk.size(), v.bytes);
        BOOST_CHECK_EQUAL(AnchorOpCount(spk), v.opcodes);
        BOOST_CHECK_LE(spk.size(), MAX_ANCHOA_ANCHOR_SIZE);
        std::vector<unsigned char> solutions;
        BOOST_CHECK_EQUAL(Solver(spk, solutions), TxoutType::ANCHOA_ANCHOR);
        BOOST_CHECK_EQUAL(HashPrefix(SHA256(spk), v.sha16), true);
    }
}

BOOST_FIXTURE_TEST_CASE(anchor_spending_vectors, BasicTestingSetup)
{
    // scriptSig = wid || r || s || z — push-only, no signature
    static const struct { const char *wid; unsigned r; unsigned s; unsigned z; } SIGS[] = {
        {"00", 379640989u, 402585597u, 303471019u},
        {"01", 359505054u, 413908056u, 312284495u},
        {"02", 416106881u, 347557684u, 322033040u},
        {"03", 318471062u, 344109892u, 423116651u},
    };
    for (const auto &v : SIGS) {
        CScript ssig(ParseHex(ReadVectorFile(v.wid + 1)));        // scriptsig_wN.hex
        BOOST_CHECK(ssig.IsPushOnly());
        BOOST_CHECK_EQUAL(ssig.size(), 16u);
        std::vector<std::vector<unsigned char>> stack = ToStack(ssig);
        BOOST_CHECK_EQUAL(stack.size(), 4);
        BOOST_CHECK_EQUAL(ToNumeric(stack[1]) + ToNumeric(stack[2]) + ToNumeric(stack[3]),
                          ANCHOA_TARGET);                        // the seal
    }
}

BOOST_FIXTURE_TEST_CASE(anchor_transactions, BasicTestingSetup)
{
    // funding_synthetic.hex: 4 anchors + OP_RETURN annex, 14796 bytes, 0 sigops
    CTransactionRef fund = DeserializeTx(ReadVectorFile("funding_synthetic"));
    BOOST_CHECK_EQUAL(fund->vout.size(), 5u);
    BOOST_CHECK_EQUAL(GetTotalTransactionSigOpsCost(*fund), 0);
    int anchors = 0;
    std::vector<unsigned char> solutions;
    for (const CTxOut &o : fund->vout) {
        if (Solver(o.scriptPubKey, solutions) == TxoutType::ANCHOA_ANCHOR) ++anchors;
    }
    BOOST_CHECK_EQUAL(anchors, 4);
    BOOST_CHECK_LE(anchors, static_cast<int>(MAX_ANCHOA_ANCHORS_PER_TX));

    // spending.hex: 4 inputs, scriptSig only, 290 bytes
    CTransactionRef spend = DeserializeTx(ReadVectorFile("spending"));
    BOOST_CHECK_EQUAL(spend->vin.size(), 4u);
    BOOST_CHECK_EQUAL(GetTotalTransactionSigOpsCost(*spend), 0);
    for (const CTxIn &in : spend->vin) {
        BOOST_CHECK(in.scriptSig.IsPushOnly());
        BOOST_CHECK_EQUAL(in.scriptSig.size(), 16u);
    }
}

} // namespace