// lms.cpp - written and placed in the public domain by Colin Brown
//           LMS/LM-OTS implementation (RFC 8554, NIST SP 800-208)
//           SHA-256 only. The implementation hardcodes SHA256
//           for all hash operations, matching the SHA256_M32 parameter sets.

#include <cryptopp/pch.h>
#include <cryptopp/sha.h>
#include <cryptopp/misc.h>
#include <cryptopp/secblock.h>
#include <cryptopp/asn.h>
#include <cryptopp/oids.h>

#include <cstring>

#include "lms_params.h"

NAMESPACE_BEGIN(CryptoPP)
NAMESPACE_BEGIN(LMS_Internal)

// ==================== LM-OTS Private Key Derivation ====================
// RFC 8554 Appendix A: x_q[i] = H(I || u32str(q) || u16str(i) || u8str(0xff) || SEED)

/// \brief Derive a single OTS chain private key element
/// \param out output buffer (n bytes)
/// \param I the 16-byte identifier
/// \param q the leaf index
/// \param i the chain index (0 to p-1)
/// \param SEED the secret seed (n bytes)
/// \param n hash output length
static void lmots_derive_chain_key(byte *out, const byte *I, uint32_t q,
                                   uint16_t i, const byte *SEED, unsigned int n)
{
    SHA256 hash;
    byte buf4[4], buf2[2], buf1[1];

    hash.Update(I, 16);
    u32str(buf4, q);
    hash.Update(buf4, 4);
    u16str(buf2, i);
    hash.Update(buf2, 2);
    u8str(buf1, 0xff);
    hash.Update(buf1, 1);
    hash.Update(SEED, n);
    hash.TruncatedFinal(out, n);
}

// ==================== Winternitz Chain Iteration ====================
// RFC 8554 Section 4.4: tmp = H(I || u32str(q) || u16str(i) || u8str(j) || tmp)

/// \brief Apply one step of the Winternitz hash chain
/// \param tmp in/out buffer (n bytes), modified in place
/// \param I the 16-byte identifier
/// \param q the leaf index
/// \param i the chain index
/// \param j the iteration index
/// \param n hash output length
static void lmots_chain_step(byte *tmp, const byte *I, uint32_t q,
                             uint16_t i, uint8_t j, unsigned int n)
{
    SHA256 hash;
    byte buf4[4], buf2[2], buf1[1];

    hash.Update(I, 16);
    u32str(buf4, q);
    hash.Update(buf4, 4);
    u16str(buf2, i);
    hash.Update(buf2, 2);
    u8str(buf1, j);
    hash.Update(buf1, 1);
    hash.Update(tmp, n);
    hash.TruncatedFinal(tmp, n);
}

/// \brief Apply multiple steps of the Winternitz hash chain
/// \param tmp in/out buffer (n bytes)
/// \param I the 16-byte identifier
/// \param q the leaf index
/// \param i the chain index
/// \param startJ starting iteration
/// \param steps number of iterations to apply
/// \param n hash output length
static void lmots_chain(byte *tmp, const byte *I, uint32_t q,
                        uint16_t i, unsigned int startJ, unsigned int steps,
                        unsigned int n)
{
    for (unsigned int j = startJ; j < startJ + steps; j++)
        lmots_chain_step(tmp, I, q, i, static_cast<uint8_t>(j), n);
}

// ==================== LM-OTS Public Key Computation ====================
// RFC 8554 Algorithm 4b (generating K from private key)
// K = H(I || u32str(q) || u16str(D_PBLC) || z[0] || ... || z[p-1])
// where z[i] = chain(x[i], 0, 2^w - 1)

void lmots_compute_public_key(byte *K, const byte *I, uint32_t q,
                              const byte *SEED, const OTSParams &params)
{
    const unsigned int n = params.n;
    const unsigned int p = params.p;
    const unsigned int maxJ = (1u << params.w) - 1;

    // Compute the hash: H(I || u32str(q) || u16str(D_PBLC) || z[0] || ... || z[p-1])
    SHA256 final_hash;
    byte buf4[4], buf2[2];

    final_hash.Update(I, 16);
    u32str(buf4, q);
    final_hash.Update(buf4, 4);
    u16str(buf2, D_PBLC);
    final_hash.Update(buf2, 2);

    SecByteBlock tmp(n);
    for (unsigned int i = 0; i < p; i++)
    {
        // Derive x[i] = chain private key element
        lmots_derive_chain_key(tmp, I, q, static_cast<uint16_t>(i), SEED, n);
        // Chain from 0 to 2^w - 1
        lmots_chain(tmp, I, q, static_cast<uint16_t>(i), 0, maxJ, n);
        final_hash.Update(tmp, n);
    }
    final_hash.TruncatedFinal(K, n);

    SecureWipeBuffer(tmp.data(), tmp.size());
}

// ==================== LM-OTS Signing ====================
// RFC 8554 Algorithm 3

void lmots_sign(byte *sig, const byte *message, size_t messageLen,
                const byte *I, uint32_t q, const byte *SEED,
                const byte *C, const OTSParams &params)
{
    const unsigned int n = params.n;
    const unsigned int p = params.p;
    const unsigned int w = params.w;
    const unsigned int ls = params.ls;
    const unsigned int u = params.u;

    // Bound n before sizing the hash and checksum buffers.
    if (n == 0 || n > SHA256::DIGESTSIZE)
        throw InvalidArgument("LM-OTS: invalid hash output length");

    u32str(sig, params.type_id);
    byte *sig_C = sig + 4;
    byte *sig_y = sig + 4 + n;

    std::memcpy(sig_C, C, n);

    SecByteBlock Q(n);
    {
        SHA256 hash;
        byte buf4[4], buf2[2];
        hash.Update(I, 16);
        u32str(buf4, q);
        hash.Update(buf4, 4);
        u16str(buf2, D_MESG);
        hash.Update(buf2, 2);
        hash.Update(C, n);
        hash.Update(message, messageLen);
        hash.TruncatedFinal(Q, n);
    }

    byte cksm_bytes[2];
    u16str(cksm_bytes, checksum(Q, w, ls, u));

    // Build Q || Cksm for coefficient extraction
    SecByteBlock Q_cksm(n + 2);
    std::memcpy(Q_cksm, Q, n);
    std::memcpy(Q_cksm + n, cksm_bytes, 2);

    SecByteBlock tmp(n);
    for (unsigned int i = 0; i < p; i++)
    {
        unsigned int a = coef(Q_cksm, i, w);

        // Derive x[i]
        lmots_derive_chain_key(tmp, I, q, static_cast<uint16_t>(i), SEED, n);
        // Chain from 0 to a
        lmots_chain(tmp, I, q, static_cast<uint16_t>(i), 0, a, n);
        // Write y[i] to signature
        std::memcpy(sig_y + static_cast<size_t>(i) * n, tmp, n);
    }

    SecureWipeBuffer(tmp.data(), tmp.size());
    SecureWipeBuffer(Q.data(), Q.size());
    SecureWipeBuffer(Q_cksm.data(), Q_cksm.size());
}

// ==================== LM-OTS Candidate Key from Signature ====================
// RFC 8554 Algorithm 4a

void lmots_compute_candidate_key(byte *Kc, const byte *sig,
                                 const byte *message, size_t messageLen,
                                 const byte *I, uint32_t q,
                                 const OTSParams &params)
{
    const unsigned int n = params.n;
    const unsigned int p = params.p;
    const unsigned int w = params.w;
    const unsigned int ls = params.ls;
    const unsigned int u = params.u;
    const unsigned int maxJ = (1u << w) - 1;

    // Bound n before sizing the hash and checksum buffers.
    if (n == 0 || n > SHA256::DIGESTSIZE)
        throw InvalidArgument("LM-OTS: invalid hash output length");

    // Parse signature: type(4) + C(n) + y[0..p-1](p*n)
    const byte *sig_C = sig + 4;
    const byte *sig_y = sig + 4 + n;

    SecByteBlock Q(n);
    {
        SHA256 hash;
        byte buf4[4], buf2[2];
        hash.Update(I, 16);
        u32str(buf4, q);
        hash.Update(buf4, 4);
        u16str(buf2, D_MESG);
        hash.Update(buf2, 2);
        hash.Update(sig_C, n);
        hash.Update(message, messageLen);
        hash.TruncatedFinal(Q, n);
    }

    byte cksm_bytes[2];
    u16str(cksm_bytes, checksum(Q, w, ls, u));

    SecByteBlock Q_cksm(n + 2);
    std::memcpy(Q_cksm, Q, n);
    std::memcpy(Q_cksm + n, cksm_bytes, 2);

    // Kc = H(I || u32str(q) || u16str(D_PBLC) || z[0] || ... || z[p-1])
    SHA256 final_hash;
    byte buf4[4], buf2[2];

    final_hash.Update(I, 16);
    u32str(buf4, q);
    final_hash.Update(buf4, 4);
    u16str(buf2, D_PBLC);
    final_hash.Update(buf2, 2);

    SecByteBlock tmp(n);
    for (unsigned int i = 0; i < p; i++)
    {
        unsigned int a = coef(Q_cksm, i, w);

        // Copy y[i] from signature
        std::memcpy(tmp, sig_y + static_cast<size_t>(i) * n, n);
        // Chain from a to 2^w - 1
        lmots_chain(tmp, I, q, static_cast<uint16_t>(i), a, maxJ - a, n);
        final_hash.Update(tmp, n);
    }
    final_hash.TruncatedFinal(Kc, n);

    SecureWipeBuffer(tmp.data(), tmp.size());
    SecureWipeBuffer(Q.data(), Q.size());
    SecureWipeBuffer(Q_cksm.data(), Q_cksm.size());
}

// ==================== LMS Merkle Tree ====================

/// \brief Compute LMS leaf node hash
/// \details leaf = H(I || u32str(r) || u16str(D_LEAF) || K)
///  where r = node number = 2^h + q, K = OTS public key for leaf q
void lms_leaf_hash(byte *out, const byte *I, uint32_t r,
                   const byte *K, unsigned int m)
{
    SHA256 hash;
    byte buf4[4], buf2[2];

    hash.Update(I, 16);
    u32str(buf4, r);
    hash.Update(buf4, 4);
    u16str(buf2, D_LEAF);
    hash.Update(buf2, 2);
    hash.Update(K, m);
    hash.TruncatedFinal(out, m);
}

/// \brief Compute LMS internal node hash
/// \details node = H(I || u32str(r) || u16str(D_INTR) || left || right)
void lms_interior_hash(byte *out, const byte *I, uint32_t r,
                       const byte *left, const byte *right,
                       unsigned int m)
{
    SHA256 hash;
    byte buf4[4], buf2[2];

    hash.Update(I, 16);
    u32str(buf4, r);
    hash.Update(buf4, 4);
    u16str(buf2, D_INTR);
    hash.Update(buf2, 2);
    hash.Update(left, m);
    hash.Update(right, m);
    hash.TruncatedFinal(out, m);
}

/// \brief Compute the full LMS Merkle tree
/// \param tree output buffer for all 2^(h+1) nodes, each m bytes.
///  tree[0] is unused. tree[1] is the root. tree[2^h .. 2^(h+1)-1] are leaves.
/// \param I the 16-byte identifier
/// \param SEED the secret seed
/// \param lmsParams LMS parameter set
/// \param otsParams LM-OTS parameter set
/// \details Computes and stores the full tree in memory.
///  This is acceptable for H5 (32 leaves) and H10 (1024 leaves) but
///  must be replaced with incremental traversal for larger heights.
void lms_compute_full_tree(byte *tree, const byte *I, const byte *SEED,
                           const LMSParams &lmsParams, const OTSParams &otsParams)
{
    const unsigned int h = lmsParams.h;
    const unsigned int m = lmsParams.m;
    const uint32_t numLeaves = 1u << h;

    // Compute leaf nodes: tree[2^h + q] = H(I || u32str(2^h + q) || D_LEAF || K_q)
    SecByteBlock K(m);
    for (uint32_t q = 0; q < numLeaves; q++)
    {
        lmots_compute_public_key(K, I, q, SEED, otsParams);
        lms_leaf_hash(tree + static_cast<size_t>(numLeaves + q) * m,
                      I, numLeaves + q, K, m);
    }
    SecureWipeBuffer(K.data(), K.size());

    // Compute interior nodes bottom-up
    for (uint32_t r = numLeaves; r-- > 1; )
    {
        lms_interior_hash(tree + static_cast<size_t>(r) * m, I, r,
                          tree + static_cast<size_t>(2 * r) * m,
                          tree + static_cast<size_t>(2 * r + 1) * m, m);
    }
}

/// \brief Extract the authentication path for leaf q from a precomputed tree
/// \param path output buffer (h * m bytes)
/// \param tree the full precomputed tree
/// \param q the leaf index
/// \param lmsParams LMS parameter set
void lms_extract_auth_path(byte *path, const byte *tree, uint32_t q,
                           const LMSParams &lmsParams)
{
    const unsigned int h = lmsParams.h;
    const unsigned int m = lmsParams.m;
    const uint32_t numLeaves = 1u << h;

    // Walk from leaf to root, collecting sibling hashes
    uint32_t node = numLeaves + q;
    for (unsigned int level = 0; level < h; level++)
    {
        uint32_t sibling = node ^ 1;  // XOR with 1 gives sibling
        std::memcpy(path + static_cast<size_t>(level) * m,
                    tree + static_cast<size_t>(sibling) * m, m);
        node = node / 2;  // move to parent
    }
}

/// \brief Verify an LMS authentication path against a known root
/// \param candidateLeaf the candidate leaf hash (m bytes)
/// \param path the authentication path (h * m bytes)
/// \param q the leaf index
/// \param root the known tree root (m bytes, T[1])
/// \param I the 16-byte identifier
/// \param lmsParams LMS parameter set
/// \return true if the candidate root matches the known root
bool lms_verify_path(const byte *candidateLeaf, const byte *path,
                     uint32_t q, const byte *root, const byte *I,
                     const LMSParams &lmsParams)
{
    const unsigned int h = lmsParams.h;
    const unsigned int m = lmsParams.m;
    const uint32_t numLeaves = 1u << h;

    SecByteBlock tmp(m);
    std::memcpy(tmp, candidateLeaf, m);

    uint32_t node = numLeaves + q;
    for (unsigned int level = 0; level < h; level++)
    {
        const byte *sibling = path + static_cast<size_t>(level) * m;
        uint32_t parent = node / 2;

        if (node % 2 == 0)
        {
            // node is left child
            lms_interior_hash(tmp, I, parent, tmp, sibling, m);
        }
        else
        {
            // node is right child
            lms_interior_hash(tmp, I, parent, sibling, tmp, m);
        }
        node = parent;
    }

    // Constant-time comparison with known root
    return VerifyBufsEqual(tmp, root, m);
}

/// \brief Check an extracted authentication path against the signer's own tree
/// \param path the authentication path (h * m bytes)
/// \param tree the full precomputed tree
/// \param q the leaf index
/// \param I the 16-byte identifier
/// \param lmsParams LMS parameter set
/// \return true if leaf q and the path give the tree root
static bool lms_check_auth_path(const byte *path, const byte *tree, uint32_t q,
                                const byte *I, const LMSParams &lmsParams)
{
    const size_t m = lmsParams.m;
    const uint32_t numLeaves = 1u << lmsParams.h;

    return lms_verify_path(tree + (numLeaves + q) * m, path, q,
                           tree + m, I, lmsParams);
}

// ==================== LMS Public Key Byte Assembly ====================

/// \brief Assemble LMS public key bytes: LMS_type(4) + OTS_type(4) + I(16) + T[1](m)
/// \param out output buffer (must be at least 4+4+16+m bytes)
/// \param lmsTypeId LMS algorithm type ID
/// \param otsTypeId LM-OTS algorithm type ID
/// \param I 16-byte identifier
/// \param root tree root T[1] (m bytes)
/// \param m hash output length
void build_lms_public_key_bytes(byte *out, uint32_t lmsTypeId, uint32_t otsTypeId,
                                const byte *I, const byte *root, unsigned int m)
{
    u32str(out, lmsTypeId);
    u32str(out + 4, otsTypeId);
    std::memcpy(out + 8, I, 16);
    std::memcpy(out + 24, root, m);
}

// ==================== HSS Child Key Derivation ====================
// ACVP convention: same Appendix A formula with reserved chain indices.

void derive_child_seed(byte *childSeed, const byte *parentI,
                       uint32_t parentLeaf, const byte *parentSeed,
                       unsigned int n)
{
    SHA256 hash;
    byte buf4[4], buf2[2], buf1[1];

    hash.Update(parentI, 16);
    u32str(buf4, parentLeaf);
    hash.Update(buf4, 4);
    u16str(buf2, 0xFFFE);  // i = 65534: child SEED
    hash.Update(buf2, 2);
    u8str(buf1, 0xFF);
    hash.Update(buf1, 1);
    hash.Update(parentSeed, n);
    hash.TruncatedFinal(childSeed, n);
}

void derive_child_identifier(byte *childI, const byte *parentI,
                              uint32_t parentLeaf, const byte *parentSeed,
                              unsigned int n)
{
    SHA256 hash;
    byte buf4[4], buf2[2], buf1[1];

    hash.Update(parentI, 16);
    u32str(buf4, parentLeaf);
    hash.Update(buf4, 4);
    u16str(buf2, 0xFFFF);  // i = 65535: child identifier
    hash.Update(buf2, 2);
    u8str(buf1, 0xFF);
    hash.Update(buf1, 1);
    hash.Update(parentSeed, n);
    hash.TruncatedFinal(childI, 16);  // I is always 16 bytes
}

NAMESPACE_END  // LMS_Internal
NAMESPACE_END  // CryptoPP

// ==================== Template Implementations ====================
// These require the public header for template class definitions.

#include <cryptopp/lms.h>

NAMESPACE_BEGIN(CryptoPP)

namespace LMS_Internal {
    template <class OTS_PARAMS>
    inline OTSParams MakeOTSParams() {
        return OTSParams{OTS_PARAMS::TYPE_ID, OTS_PARAMS::N, OTS_PARAMS::W,
                         OTS_PARAMS::P, OTS_PARAMS::LS, OTS_PARAMS::U};
    }

    template <class LMS_PARAMS>
    inline LMSParams MakeLMSParams() {
        return LMSParams{LMS_PARAMS::TYPE_ID, LMS_PARAMS::M, LMS_PARAMS::H};
    }
}

// ******************** LMSPublicKey ************************* //

template <class LMS_PARAMS, class OTS_PARAMS>
void LMSPublicKey<LMS_PARAMS, OTS_PARAMS>::SetPublicKey(const byte *pk, size_t len)
{
    if (!pk || len != PUBLIC_KEY_SIZE)
        throw InvalidArgument("LMSPublicKey: invalid public key length");
    m_pk.Assign(pk, len);
}

template <class LMS_PARAMS, class OTS_PARAMS>
bool LMSPublicKey<LMS_PARAMS, OTS_PARAMS>::Validate(RandomNumberGenerator &rng, unsigned int level) const
{
    CRYPTOPP_UNUSED(rng);
    CRYPTOPP_UNUSED(level);
    if (m_pk.size() != PUBLIC_KEY_SIZE)
        return false;

    // Verify embedded type IDs match the parameter set
    using namespace LMS_Internal;
    uint32_t lmsType = LoadBE32(m_pk);
    uint32_t otsType = LoadBE32(m_pk + 4);
    return lmsType == LMS_PARAMS::TYPE_ID && otsType == OTS_PARAMS::TYPE_ID;
}

template <class LMS_PARAMS, class OTS_PARAMS>
bool LMSPublicKey<LMS_PARAMS, OTS_PARAMS>::GetVoidValue(
    const char *name, const std::type_info &valueType, void *pValue) const
{
    CRYPTOPP_UNUSED(name); CRYPTOPP_UNUSED(valueType); CRYPTOPP_UNUSED(pValue);
    return false;
}

template <class LMS_PARAMS, class OTS_PARAMS>
void LMSPublicKey<LMS_PARAMS, OTS_PARAMS>::AssignFrom(const NameValuePairs &source)
{
    CRYPTOPP_UNUSED(source);
}

template <class LMS_PARAMS, class OTS_PARAMS>
void LMSPublicKey<LMS_PARAMS, OTS_PARAMS>::DEREncode(BufferedTransformation &bt) const
{
    // Guard before the outer SEQUENCE so an invalid key writes nothing.
    // The typecode comparison catches default-constructed keys, whose
    // m_pk is zero-filled at full size.
    if (m_pk.size() != PUBLIC_KEY_SIZE ||
        LMS_Internal::LoadBE32(m_pk) != LMS_PARAMS::TYPE_ID ||
        LMS_Internal::LoadBE32(m_pk + 4) != OTS_PARAMS::TYPE_ID)
        throw InvalidArgument("LMSPublicKey: invalid public key");

    // X.509 SubjectPublicKeyInfo format (RFC 9802)
    // AlgorithmIdentifier parameters MUST be absent (not NULL)
    DERSequenceEncoder publicKeyInfo(bt);
        DERSequenceEncoder algorithm(publicKeyInfo);
            GetAlgorithmID().DEREncode(algorithm);
        algorithm.MessageEnd();

        // RFC 9802 HSS L=1 form: u32str(1) || lms_public_key
        SecByteBlock encodedKey(4 + PUBLIC_KEY_SIZE);
        LMS_Internal::u32str(encodedKey.begin(), 1);
        std::memcpy(encodedKey.begin() + 4, m_pk.begin(), PUBLIC_KEY_SIZE);
        DEREncodeBitString(publicKeyInfo, encodedKey.begin(), encodedKey.size());
    publicKeyInfo.MessageEnd();
}

template <class LMS_PARAMS, class OTS_PARAMS>
void LMSPublicKey<LMS_PARAMS, OTS_PARAMS>::BERDecode(BufferedTransformation &bt)
{
    // X.509 SubjectPublicKeyInfo format (RFC 9802)
    BERSequenceDecoder publicKeyInfo(bt);
        BERSequenceDecoder algorithm(publicKeyInfo);
            OID oid(algorithm);
            if (oid != GetAlgorithmID())
                BERDecodeError();
        algorithm.MessageEnd();

        SecByteBlock subjectPublicKey;
        unsigned int unusedBits;
        BERDecodeBitString(publicKeyInfo, subjectPublicKey, unusedBits);
        if (unusedBits != 0)
            BERDecodeError();

        SecByteBlock decodedKey(PUBLIC_KEY_SIZE);
        if (subjectPublicKey.size() == PUBLIC_KEY_SIZE + 4)
        {
            // RFC 9802 HSS L=1 form: u32str(1) || lms_public_key
            if (LMS_Internal::LoadBE32(subjectPublicKey) != 1)
                BERDecodeError();
            std::memcpy(decodedKey, subjectPublicKey + 4, PUBLIC_KEY_SIZE);
        }
        else if (subjectPublicKey.size() == PUBLIC_KEY_SIZE)
        {
            // Legacy form (2026.6.0 through 2026.8.x): raw lms_public_key
            std::memcpy(decodedKey, subjectPublicKey.begin(), PUBLIC_KEY_SIZE);
        }
        else
            BERDecodeError();

    publicKeyInfo.MessageEnd();

    SetPublicKey(decodedKey.begin(), PUBLIC_KEY_SIZE);
}

// ******************** LMSPrivateKey ************************* //

template <class LMS_PARAMS, class OTS_PARAMS>
void LMSPrivateKey<LMS_PARAMS, OTS_PARAMS>::SetPrivateKey(
    const byte *seed, size_t seedLen,
    const byte *identifier, size_t idLen)
{
    if (!seed || seedLen != SEED_SIZE)
        throw InvalidArgument("LMSPrivateKey: invalid seed length");
    if (!identifier || idLen != I_SIZE)
        throw InvalidArgument("LMSPrivateKey: invalid identifier length");
    m_seed.Assign(seed, seedLen);
    m_I.Assign(identifier, idLen);
}

template <class LMS_PARAMS, class OTS_PARAMS>
void LMSPrivateKey<LMS_PARAMS, OTS_PARAMS>::GenerateRandom(
    RandomNumberGenerator &rng, const NameValuePairs &params)
{
    CRYPTOPP_UNUSED(params);
    SecByteBlock seed(SEED_SIZE), identifier(I_SIZE);
    rng.GenerateBlock(seed, SEED_SIZE);
    rng.GenerateBlock(identifier, I_SIZE);
    m_seed.swap(seed);
    m_I.swap(identifier);
}

template <class LMS_PARAMS, class OTS_PARAMS>
void LMSPrivateKey<LMS_PARAMS, OTS_PARAMS>::MakePublicKey(
    LMSPublicKey<LMS_PARAMS, OTS_PARAMS> &pub) const
{
    using namespace LMS_Internal;

    if (m_seed.size() != SEED_SIZE || m_I.size() != I_SIZE)
        throw InvalidArgument("LMSPrivateKey: invalid private key");

    const OTSParams otsP = MakeOTSParams<OTS_PARAMS>();
    const LMSParams lmsP = MakeLMSParams<LMS_PARAMS>();

    const unsigned int m = LMS_PARAMS::M;
    const uint32_t numNodes = 2u * (1u << LMS_PARAMS::H);

    // Compute full tree
    SecByteBlock tree(static_cast<size_t>(numNodes) * m);
    lms_compute_full_tree(tree, m_I, m_seed, lmsP, otsP);

    // Build public key: LMS type(4) + OTS type(4) + I(16) + T[1](m)
    const size_t pkLen = 4 + 4 + 16 + m;
    SecByteBlock pkBuf(pkLen);
    build_lms_public_key_bytes(pkBuf, LMS_PARAMS::TYPE_ID, OTS_PARAMS::TYPE_ID,
                               m_I, tree + m, m);

    pub.SetPublicKey(pkBuf, pkLen);

    SecureWipeBuffer(tree.data(), tree.size());
}

template <class LMS_PARAMS, class OTS_PARAMS>
bool LMSPrivateKey<LMS_PARAMS, OTS_PARAMS>::Validate(
    RandomNumberGenerator &rng, unsigned int level) const
{
    CRYPTOPP_UNUSED(rng);
    CRYPTOPP_UNUSED(level);
    return m_seed.size() == SEED_SIZE && m_I.size() == I_SIZE;
}

template <class LMS_PARAMS, class OTS_PARAMS>
bool LMSPrivateKey<LMS_PARAMS, OTS_PARAMS>::GetVoidValue(
    const char *name, const std::type_info &valueType, void *pValue) const
{
    CRYPTOPP_UNUSED(name); CRYPTOPP_UNUSED(valueType); CRYPTOPP_UNUSED(pValue);
    return false;
}

template <class LMS_PARAMS, class OTS_PARAMS>
void LMSPrivateKey<LMS_PARAMS, OTS_PARAMS>::AssignFrom(const NameValuePairs &source)
{
    CRYPTOPP_UNUSED(source);
}

template <class LMS_PARAMS, class OTS_PARAMS>
void LMSPrivateKey<LMS_PARAMS, OTS_PARAMS>::DEREncode(BufferedTransformation &bt) const
{
    // Empty until GenerateRandom or SetPrivateKey; check before any output.
    if (m_seed.size() != SEED_SIZE || m_I.size() != I_SIZE)
        throw InvalidArgument("LMSPrivateKey: invalid private key");

    // Library PKCS#8 wrapping with LMS OID.
    // Private key payload is SEED || I (concatenated, no leaf index).
    // This is not an RFC-defined private key format.
    DERSequenceEncoder privateKeyInfo(bt);
        DEREncodeUnsigned<word32>(privateKeyInfo, 0);  // version 0 only

        DERSequenceEncoder algorithm(privateKeyInfo);
            GetAlgorithmID().DEREncode(algorithm);
        algorithm.MessageEnd();

        DERGeneralEncoder octetString(privateKeyInfo, OCTET_STRING);
            DERGeneralEncoder privateKey(octetString, OCTET_STRING);
                privateKey.Put(m_seed.begin(), SEED_SIZE);
                privateKey.Put(m_I.begin(), I_SIZE);
            privateKey.MessageEnd();
        octetString.MessageEnd();

    privateKeyInfo.MessageEnd();
}

template <class LMS_PARAMS, class OTS_PARAMS>
void LMSPrivateKey<LMS_PARAMS, OTS_PARAMS>::BERDecode(BufferedTransformation &bt)
{
    // Library PKCS#8 wrapping with LMS OID. Version 0 only.
    const size_t privKeyLen = EnumToInt(SEED_SIZE) + EnumToInt(I_SIZE);

    SecByteBlock seed(SEED_SIZE);
    SecByteBlock identifier(I_SIZE);

    BERSequenceDecoder privateKeyInfo(bt);
        word32 version;
        BERDecodeUnsigned<word32>(privateKeyInfo, version, INTEGER, 0, 0);

        BERSequenceDecoder algorithm(privateKeyInfo);
            OID oid(algorithm);
            if (oid != GetAlgorithmID())
                BERDecodeError();
        algorithm.MessageEnd();

        BERGeneralDecoder octetString(privateKeyInfo, OCTET_STRING);
            BERGeneralDecoder privateKey(octetString, OCTET_STRING);
                if (!privateKey.IsDefiniteLength() ||
                    privateKey.RemainingLength() != privKeyLen)
                    BERDecodeError();
                privateKey.Get(seed.begin(), SEED_SIZE);
                privateKey.Get(identifier.begin(), I_SIZE);
            privateKey.MessageEnd();
        octetString.MessageEnd();

    privateKeyInfo.MessageEnd();

    SetPrivateKey(seed.begin(), SEED_SIZE, identifier.begin(), I_SIZE);
}

// ******************** LMSVerifier ************************* //

template <class LMS_PARAMS, class OTS_PARAMS>
LMSVerifier<LMS_PARAMS, OTS_PARAMS>::LMSVerifier(const byte *publicKey, size_t len)
{
    m_key.SetPublicKey(publicKey, len);
}

template <class LMS_PARAMS, class OTS_PARAMS>
bool LMSVerifier<LMS_PARAMS, OTS_PARAMS>::VerifyAndRestart(
    PK_MessageAccumulator &messageAccumulator) const
{
    using namespace LMS_Internal;

    MessageAccumulatorType &accum = static_cast<MessageAccumulatorType&>(messageAccumulator);

    const byte *sig = accum.signature();
    const byte *message = accum.data();
    const size_t messageLen = accum.size();
    const unsigned int m = LMS_PARAMS::M;
    const unsigned int h = LMS_PARAMS::H;

    const OTSParams otsP = MakeOTSParams<OTS_PARAMS>();
    const LMSParams lmsP = MakeLMSParams<LMS_PARAMS>();

    // The key's typecodes must match the parameter set (RFC 8554, Section 5.4.2).
    if (!m_key.Validate(NullRNG(), 0))
    {
        accum.Restart();
        return false;
    }

    // Parse LMS signature: q(4) + OTS sig(ots_sig_len) + LMS type(4) + auth path(h*m)
    const size_t otsSigLen = otsP.SigLen();
    const size_t expectedSigLen = 4 + otsSigLen + 4 + static_cast<size_t>(h) * m;

    if (expectedSigLen != SIGNATURE_LENGTH)
    {
        accum.Restart();
        return false;
    }

    // Extract q
    const byte *sig_q = sig;
    uint32_t q = LoadBE32(sig_q);

    // Validate q is in range
    if (q >= static_cast<uint32_t>(1u << h))
    {
        accum.Restart();
        return false;
    }

    // Extract OTS signature, LMS type, auth path
    const byte *otsSig = sig + 4;
    const byte *sig_lmsType = sig + 4 + otsSigLen;
    const byte *authPath = sig + 4 + otsSigLen + 4;

    // Verify LMS type matches
    uint32_t sigLmsType = LoadBE32(sig_lmsType);

    if (sigLmsType != LMS_PARAMS::TYPE_ID)
    {
        accum.Restart();
        return false;
    }

    // Verify OTS type in signature matches
    uint32_t sigOtsType = LoadBE32(otsSig);

    if (sigOtsType != OTS_PARAMS::TYPE_ID)
    {
        accum.Restart();
        return false;
    }

    // Compute candidate OTS public key from signature
    SecByteBlock Kc(m);
    lmots_compute_candidate_key(Kc, otsSig, message, messageLen,
                                m_key.GetI(), q, otsP);

    // Compute candidate leaf hash
    const uint32_t numLeaves = 1u << h;
    SecByteBlock candidateLeaf(m);
    lms_leaf_hash(candidateLeaf, m_key.GetI(), numLeaves + q, Kc, m);

    // Verify auth path against stored root
    bool result = lms_verify_path(candidateLeaf, authPath, q,
                                  m_key.GetRoot(), m_key.GetI(), lmsP);

    SecureWipeBuffer(Kc.data(), Kc.size());
    SecureWipeBuffer(candidateLeaf.data(), candidateLeaf.size());

    accum.Restart();
    return result;
}

// ******************** LMSSigner ************************* //

template <class LMS_PARAMS, class OTS_PARAMS>
LMSSigner<LMS_PARAMS, OTS_PARAMS>::LMSSigner(
    const PrivateKeyType &key, SignerStateStore &store)
    : m_key(key), m_store(&store)
{
    if (!m_key.Validate(NullRNG(), 0))
        throw InvalidArgument("LMSSigner: invalid private key");

    // Precompute the Merkle tree on first construction.
    // Full tree stored in memory (suitable for H5/H10).
    using namespace LMS_Internal;

    const OTSParams otsP = MakeOTSParams<OTS_PARAMS>();
    const LMSParams lmsP = MakeLMSParams<LMS_PARAMS>();

    const unsigned int m = LMS_PARAMS::M;
    const uint32_t numNodes = 2u * (1u << LMS_PARAMS::H);

    m_tree.resize(static_cast<size_t>(numNodes) * m);
    lms_compute_full_tree(m_tree, key.GetIdentifierBytePtr(),
                          key.GetSeedBytePtr(), lmsP, otsP);
}

template <class LMS_PARAMS, class OTS_PARAMS>
void LMSSigner<LMS_PARAMS, OTS_PARAMS>::SignMessage(
    RandomNumberGenerator &rng,
    const byte *message, size_t messageLen,
    byte *signature)
{
    if (!signature)
        throw InvalidArgument(AlgorithmName() + ": signature buffer is null");
    if (!message && messageLen > 0)
        throw InvalidArgument(AlgorithmName() + ": message is null with non-zero length");
    if (!m_store)
        throw SignerStateIntegrityFailure(AlgorithmName() + ": state store is null");
    // A failed path check empties the tree. Refuse before reserving an index.
    if (m_tree.empty())
        throw Exception(Exception::OTHER_ERROR,
            AlgorithmName() + ": signer is unusable after a failed authentication path check");

    using namespace LMS_Internal;

    const OTSParams otsP = MakeOTSParams<OTS_PARAMS>();
    const LMSParams lmsP = MakeLMSParams<LMS_PARAMS>();

    const unsigned int n = OTS_PARAMS::N;

    // Reserve (authoritative safety boundary)
    StateReservation reservation = m_store->ReserveNext();

    if (!reservation.IsValid())
        throw SignerStateIntegrityFailure(
            AlgorithmName() + ": invalid state reservation");

    if (reservation.LeafIndex() >= LMS_PARAMS::TOTAL_LEAVES)
        throw SignerStateIntegrityFailure(
            AlgorithmName() + ": state index out of range");

    uint32_t q = static_cast<uint32_t>(reservation.LeafIndex());

    try
    {
        // Generate randomiser C
        SecByteBlock C(n);
        rng.GenerateBlock(C, n);

        // The caller's buffer is written only after the commit.
        SecByteBlock staged(SIGNATURE_LENGTH);

        // Build LMS signature: q(4) + OTS_sig + LMS_type(4) + auth_path(h*m)
        u32str(staged, q);

        byte *otsSigPos = staged + 4;
        lmots_sign(otsSigPos, message, messageLen,
                   m_key.GetIdentifierBytePtr(), q,
                   m_key.GetSeedBytePtr(), C, otsP);

        const size_t otsSigLen = otsP.SigLen();
        u32str(staged + 4 + otsSigLen, LMS_PARAMS::TYPE_ID);

        byte *authPathPos = staged + 4 + otsSigLen + 4;
        lms_extract_auth_path(authPathPos, m_tree, q, lmsP);
        if (!lms_check_auth_path(authPathPos, m_tree, q,
                                 m_key.GetIdentifierBytePtr(), lmsP))
        {
            m_tree.resize(0);
            throw Exception(Exception::OTHER_ERROR,
                AlgorithmName() + ": authentication path check failed");
        }

        // C is a SecByteBlock - cleaned up by destructor on all paths.

        // Commit
        m_store->CommitReservation(reservation);
        std::memcpy(signature, staged, staged.size());
    }
    catch (...)
    {
        // Abort burns the index
        m_store->AbortReservation(reservation);
        throw;
    }
}

// ******************** Explicit LMS Template Instantiations ************************* //

template struct LMSPublicKey<LMS_SHA256_M32_H5, LMOTS_SHA256_N32_W8>;
template struct LMSPublicKey<LMS_SHA256_M32_H10, LMOTS_SHA256_N32_W8>;

template struct LMSPrivateKey<LMS_SHA256_M32_H5, LMOTS_SHA256_N32_W8>;
template struct LMSPrivateKey<LMS_SHA256_M32_H10, LMOTS_SHA256_N32_W8>;

template struct LMSVerifier<LMS_SHA256_M32_H5, LMOTS_SHA256_N32_W8>;
template struct LMSVerifier<LMS_SHA256_M32_H10, LMOTS_SHA256_N32_W8>;

template struct LMSSigner<LMS_SHA256_M32_H5, LMOTS_SHA256_N32_W8>;
template struct LMSSigner<LMS_SHA256_M32_H10, LMOTS_SHA256_N32_W8>;

template struct LMSPublicKey<LMS_SHA256_M32_H5, LMOTS_SHA256_N32_W1>;
template struct LMSPublicKey<LMS_SHA256_M32_H5, LMOTS_SHA256_N32_W2>;
template struct LMSPublicKey<LMS_SHA256_M32_H5, LMOTS_SHA256_N32_W4>;

template struct LMSPrivateKey<LMS_SHA256_M32_H5, LMOTS_SHA256_N32_W1>;
template struct LMSPrivateKey<LMS_SHA256_M32_H5, LMOTS_SHA256_N32_W2>;
template struct LMSPrivateKey<LMS_SHA256_M32_H5, LMOTS_SHA256_N32_W4>;

template struct LMSVerifier<LMS_SHA256_M32_H5, LMOTS_SHA256_N32_W1>;
template struct LMSVerifier<LMS_SHA256_M32_H5, LMOTS_SHA256_N32_W2>;
template struct LMSVerifier<LMS_SHA256_M32_H5, LMOTS_SHA256_N32_W4>;

template struct LMSSigner<LMS_SHA256_M32_H5, LMOTS_SHA256_N32_W1>;
template struct LMSSigner<LMS_SHA256_M32_H5, LMOTS_SHA256_N32_W2>;
template struct LMSSigner<LMS_SHA256_M32_H5, LMOTS_SHA256_N32_W4>;

template struct LMSPublicKey<LMS_SHA256_M32_H10, LMOTS_SHA256_N32_W1>;
template struct LMSPublicKey<LMS_SHA256_M32_H10, LMOTS_SHA256_N32_W2>;
template struct LMSPublicKey<LMS_SHA256_M32_H10, LMOTS_SHA256_N32_W4>;

template struct LMSPrivateKey<LMS_SHA256_M32_H10, LMOTS_SHA256_N32_W1>;
template struct LMSPrivateKey<LMS_SHA256_M32_H10, LMOTS_SHA256_N32_W2>;
template struct LMSPrivateKey<LMS_SHA256_M32_H10, LMOTS_SHA256_N32_W4>;

template struct LMSVerifier<LMS_SHA256_M32_H10, LMOTS_SHA256_N32_W1>;
template struct LMSVerifier<LMS_SHA256_M32_H10, LMOTS_SHA256_N32_W2>;
template struct LMSVerifier<LMS_SHA256_M32_H10, LMOTS_SHA256_N32_W4>;

template struct LMSSigner<LMS_SHA256_M32_H10, LMOTS_SHA256_N32_W1>;
template struct LMSSigner<LMS_SHA256_M32_H10, LMOTS_SHA256_N32_W2>;
template struct LMSSigner<LMS_SHA256_M32_H10, LMOTS_SHA256_N32_W4>;

// SHA-256 at tree heights 15, 20 and 25, verification only

template struct LMSPublicKey<LMS_SHA256_M32_H15, LMOTS_SHA256_N32_W1>;
template struct LMSPublicKey<LMS_SHA256_M32_H15, LMOTS_SHA256_N32_W2>;
template struct LMSPublicKey<LMS_SHA256_M32_H15, LMOTS_SHA256_N32_W4>;
template struct LMSPublicKey<LMS_SHA256_M32_H15, LMOTS_SHA256_N32_W8>;

template struct LMSPublicKey<LMS_SHA256_M32_H20, LMOTS_SHA256_N32_W1>;
template struct LMSPublicKey<LMS_SHA256_M32_H20, LMOTS_SHA256_N32_W2>;
template struct LMSPublicKey<LMS_SHA256_M32_H20, LMOTS_SHA256_N32_W4>;
template struct LMSPublicKey<LMS_SHA256_M32_H20, LMOTS_SHA256_N32_W8>;

template struct LMSPublicKey<LMS_SHA256_M32_H25, LMOTS_SHA256_N32_W1>;
template struct LMSPublicKey<LMS_SHA256_M32_H25, LMOTS_SHA256_N32_W2>;
template struct LMSPublicKey<LMS_SHA256_M32_H25, LMOTS_SHA256_N32_W4>;
template struct LMSPublicKey<LMS_SHA256_M32_H25, LMOTS_SHA256_N32_W8>;

template struct LMSVerifier<LMS_SHA256_M32_H15, LMOTS_SHA256_N32_W1>;
template struct LMSVerifier<LMS_SHA256_M32_H15, LMOTS_SHA256_N32_W2>;
template struct LMSVerifier<LMS_SHA256_M32_H15, LMOTS_SHA256_N32_W4>;
template struct LMSVerifier<LMS_SHA256_M32_H15, LMOTS_SHA256_N32_W8>;

template struct LMSVerifier<LMS_SHA256_M32_H20, LMOTS_SHA256_N32_W1>;
template struct LMSVerifier<LMS_SHA256_M32_H20, LMOTS_SHA256_N32_W2>;
template struct LMSVerifier<LMS_SHA256_M32_H20, LMOTS_SHA256_N32_W4>;
template struct LMSVerifier<LMS_SHA256_M32_H20, LMOTS_SHA256_N32_W8>;

template struct LMSVerifier<LMS_SHA256_M32_H25, LMOTS_SHA256_N32_W1>;
template struct LMSVerifier<LMS_SHA256_M32_H25, LMOTS_SHA256_N32_W2>;
template struct LMSVerifier<LMS_SHA256_M32_H25, LMOTS_SHA256_N32_W4>;
template struct LMSVerifier<LMS_SHA256_M32_H25, LMOTS_SHA256_N32_W8>;

// SHA-256/192. Signing at tree heights 5 and 10, verification at every height.

template struct LMSPublicKey<LMS_SHA256_M24_H5, LMOTS_SHA256_N24_W1>;
template struct LMSPublicKey<LMS_SHA256_M24_H5, LMOTS_SHA256_N24_W2>;
template struct LMSPublicKey<LMS_SHA256_M24_H5, LMOTS_SHA256_N24_W4>;
template struct LMSPublicKey<LMS_SHA256_M24_H5, LMOTS_SHA256_N24_W8>;

template struct LMSPublicKey<LMS_SHA256_M24_H10, LMOTS_SHA256_N24_W1>;
template struct LMSPublicKey<LMS_SHA256_M24_H10, LMOTS_SHA256_N24_W2>;
template struct LMSPublicKey<LMS_SHA256_M24_H10, LMOTS_SHA256_N24_W4>;
template struct LMSPublicKey<LMS_SHA256_M24_H10, LMOTS_SHA256_N24_W8>;

template struct LMSPublicKey<LMS_SHA256_M24_H15, LMOTS_SHA256_N24_W1>;
template struct LMSPublicKey<LMS_SHA256_M24_H15, LMOTS_SHA256_N24_W2>;
template struct LMSPublicKey<LMS_SHA256_M24_H15, LMOTS_SHA256_N24_W4>;
template struct LMSPublicKey<LMS_SHA256_M24_H15, LMOTS_SHA256_N24_W8>;

template struct LMSPublicKey<LMS_SHA256_M24_H20, LMOTS_SHA256_N24_W1>;
template struct LMSPublicKey<LMS_SHA256_M24_H20, LMOTS_SHA256_N24_W2>;
template struct LMSPublicKey<LMS_SHA256_M24_H20, LMOTS_SHA256_N24_W4>;
template struct LMSPublicKey<LMS_SHA256_M24_H20, LMOTS_SHA256_N24_W8>;

template struct LMSPublicKey<LMS_SHA256_M24_H25, LMOTS_SHA256_N24_W1>;
template struct LMSPublicKey<LMS_SHA256_M24_H25, LMOTS_SHA256_N24_W2>;
template struct LMSPublicKey<LMS_SHA256_M24_H25, LMOTS_SHA256_N24_W4>;
template struct LMSPublicKey<LMS_SHA256_M24_H25, LMOTS_SHA256_N24_W8>;

template struct LMSVerifier<LMS_SHA256_M24_H5, LMOTS_SHA256_N24_W1>;
template struct LMSVerifier<LMS_SHA256_M24_H5, LMOTS_SHA256_N24_W2>;
template struct LMSVerifier<LMS_SHA256_M24_H5, LMOTS_SHA256_N24_W4>;
template struct LMSVerifier<LMS_SHA256_M24_H5, LMOTS_SHA256_N24_W8>;

template struct LMSVerifier<LMS_SHA256_M24_H10, LMOTS_SHA256_N24_W1>;
template struct LMSVerifier<LMS_SHA256_M24_H10, LMOTS_SHA256_N24_W2>;
template struct LMSVerifier<LMS_SHA256_M24_H10, LMOTS_SHA256_N24_W4>;
template struct LMSVerifier<LMS_SHA256_M24_H10, LMOTS_SHA256_N24_W8>;

template struct LMSVerifier<LMS_SHA256_M24_H15, LMOTS_SHA256_N24_W1>;
template struct LMSVerifier<LMS_SHA256_M24_H15, LMOTS_SHA256_N24_W2>;
template struct LMSVerifier<LMS_SHA256_M24_H15, LMOTS_SHA256_N24_W4>;
template struct LMSVerifier<LMS_SHA256_M24_H15, LMOTS_SHA256_N24_W8>;

template struct LMSVerifier<LMS_SHA256_M24_H20, LMOTS_SHA256_N24_W1>;
template struct LMSVerifier<LMS_SHA256_M24_H20, LMOTS_SHA256_N24_W2>;
template struct LMSVerifier<LMS_SHA256_M24_H20, LMOTS_SHA256_N24_W4>;
template struct LMSVerifier<LMS_SHA256_M24_H20, LMOTS_SHA256_N24_W8>;

template struct LMSVerifier<LMS_SHA256_M24_H25, LMOTS_SHA256_N24_W1>;
template struct LMSVerifier<LMS_SHA256_M24_H25, LMOTS_SHA256_N24_W2>;
template struct LMSVerifier<LMS_SHA256_M24_H25, LMOTS_SHA256_N24_W4>;
template struct LMSVerifier<LMS_SHA256_M24_H25, LMOTS_SHA256_N24_W8>;

template struct LMSPrivateKey<LMS_SHA256_M24_H5, LMOTS_SHA256_N24_W1>;
template struct LMSPrivateKey<LMS_SHA256_M24_H5, LMOTS_SHA256_N24_W2>;
template struct LMSPrivateKey<LMS_SHA256_M24_H5, LMOTS_SHA256_N24_W4>;
template struct LMSPrivateKey<LMS_SHA256_M24_H5, LMOTS_SHA256_N24_W8>;

template struct LMSPrivateKey<LMS_SHA256_M24_H10, LMOTS_SHA256_N24_W1>;
template struct LMSPrivateKey<LMS_SHA256_M24_H10, LMOTS_SHA256_N24_W2>;
template struct LMSPrivateKey<LMS_SHA256_M24_H10, LMOTS_SHA256_N24_W4>;
template struct LMSPrivateKey<LMS_SHA256_M24_H10, LMOTS_SHA256_N24_W8>;

template struct LMSSigner<LMS_SHA256_M24_H5, LMOTS_SHA256_N24_W1>;
template struct LMSSigner<LMS_SHA256_M24_H5, LMOTS_SHA256_N24_W2>;
template struct LMSSigner<LMS_SHA256_M24_H5, LMOTS_SHA256_N24_W4>;
template struct LMSSigner<LMS_SHA256_M24_H5, LMOTS_SHA256_N24_W8>;

template struct LMSSigner<LMS_SHA256_M24_H10, LMOTS_SHA256_N24_W1>;
template struct LMSSigner<LMS_SHA256_M24_H10, LMOTS_SHA256_N24_W2>;
template struct LMSSigner<LMS_SHA256_M24_H10, LMOTS_SHA256_N24_W4>;
template struct LMSSigner<LMS_SHA256_M24_H10, LMOTS_SHA256_N24_W8>;

NAMESPACE_END  // CryptoPP

// ==================== HSS Template Implementations ====================

#include <cryptopp/hss.h>

NAMESPACE_BEGIN(CryptoPP)

// ******************** HSS Internal Helpers ************************* //

namespace {

/// \brief Bounded cursor for strict HSS signature parsing
/// \details Self-checking: ReadU32() and ReadBlock() return false/null
///  on underflow. Callers should still pre-check with HasAtLeast() for
///  clarity, but the cursor is safe even without pre-checks.
struct SignatureCursor
{
    const byte *data;
    size_t remaining;
    bool failed;

    bool ReadU32(uint32_t &val)
    {
        if (remaining < 4) { failed = true; return false; }
        val = LMS_Internal::LoadBE32(data);
        data += 4;
        remaining -= 4;
        return true;
    }

    const byte* ReadBlock(size_t n)
    {
        if (remaining < n) { failed = true; return NULLPTR; }
        const byte *ptr = data;
        data += n;
        remaining -= n;
        return ptr;
    }

    bool HasExactly(size_t n) const { return remaining == n; }
    bool HasAtLeast(size_t n) const { return remaining >= n; }
    bool Failed() const { return failed; }
};

/// \brief Verify a single LMS signature over arbitrary message bytes
/// \details Used by HSS verifier for both intermediate key signing and
///  final message signing. Operates on raw byte buffers, not key objects.
/// \param pubKey raw LMS public key bytes: LMS_type(4) + OTS_type(4) + I(16) + T[1](m)
/// \param message the signed message bytes
/// \param messageLen message length
/// \param lmsSig raw LMS signature: q(4) + OTS_sig + LMS_type(4) + auth_path(h*m)
/// \param lmsP LMS runtime parameters
/// \param otsP OTS runtime parameters
/// \return true if signature verifies
bool lms_verify_signature_raw(
    const byte *pubKey,
    const byte *message, size_t messageLen,
    const byte *lmsSig,
    const LMS_Internal::LMSParams &lmsP,
    const LMS_Internal::OTSParams &otsP)
{
    using namespace LMS_Internal;

    const unsigned int m = lmsP.m;
    const unsigned int h = lmsP.h;

    // Extract I and root T[1] from public key
    const byte *I = pubKey + 8;       // offset past LMS_type(4) + OTS_type(4)
    const byte *root = pubKey + 24;   // offset past LMS_type(4) + OTS_type(4) + I(16)

    // Parse q from signature
    uint32_t q = LoadBE32(lmsSig);

    if (q >= (1u << h))
        return false;

    const byte *otsSig = lmsSig + 4;
    const size_t otsSigLen = otsP.SigLen();
    const byte *authPath = lmsSig + 4 + otsSigLen + 4;

    // Verify OTS type in signature
    uint32_t sigOtsType = LoadBE32(otsSig);
    if (sigOtsType != otsP.type_id)
        return false;

    // Verify LMS type in signature
    const byte *sigLmsTypePtr = lmsSig + 4 + otsSigLen;
    uint32_t sigLmsType = LoadBE32(sigLmsTypePtr);
    if (sigLmsType != lmsP.type_id)
        return false;

    // Compute candidate OTS public key
    SecByteBlock Kc(m);
    lmots_compute_candidate_key(Kc, otsSig, message, messageLen, I, q, otsP);

    // Compute candidate leaf hash
    const uint32_t numLeaves = 1u << h;
    SecByteBlock candidateLeaf(m);
    lms_leaf_hash(candidateLeaf, I, numLeaves + q, Kc, m);

    // Verify auth path
    bool result = lms_verify_path(candidateLeaf, authPath, q, root, I, lmsP);

    SecureWipeBuffer(Kc.data(), Kc.size());
    SecureWipeBuffer(candidateLeaf.data(), candidateLeaf.size());

    return result;
}

// Fill per-level leaf counts. L <= 4.
template <class P, unsigned int I = 0, bool DONE = (I >= P::L)>
struct LevelLeaves
{
    static void Fill(uint64_t *out)
    {
        out[I] = P::template LeavesAt<I>();
        LevelLeaves<P, I + 1>::Fill(out);
    }
};

template <class P, unsigned int I>
struct LevelLeaves<P, I, true>
{
    static void Fill(uint64_t *) {}
};

// Per-level params and sizes for one sign/verify call.
template <class P, unsigned int I = 0, bool DONE = (I >= P::L)>
struct FillLevelTable
{
    template <class Table>
    static void Apply(Table &t)
    {
        t.lms[I] = LMS_Internal::MakeLMSParams<typename P::template LMSParamsAt<I> >();
        t.ots[I] = LMS_Internal::MakeOTSParams<typename P::template OTSParamsAt<I> >();
        t.sigSize[I] = P::template LMSSignatureSizeAt<I>();
        t.pubSize[I] = P::template LMSPublicKeySizeAt<I>();
        FillLevelTable<P, I + 1>::Apply(t);
    }
};

template <class P, unsigned int I>
struct FillLevelTable<P, I, true>
{
    template <class Table>
    static void Apply(Table &) {}
};

template <class P>
struct LevelTable
{
    LMS_Internal::LMSParams lms[P::L];
    LMS_Internal::OTSParams ots[P::L];
    size_t sigSize[P::L];
    size_t pubSize[P::L];

    LevelTable() { FillLevelTable<P>::Apply(*this); }
};

}  // anonymous namespace

// ******************** HSSPublicKey ************************* //

template <class HSS_PARAMS>
void HSSPublicKey<HSS_PARAMS>::SetPublicKey(const byte *pk, size_t len)
{
    if (!pk || len != PUBLIC_KEY_SIZE)
        throw InvalidArgument("HSSPublicKey: invalid public key length");
    m_pk.Assign(pk, len);
}

template <class HSS_PARAMS>
uint32_t HSSPublicKey<HSS_PARAMS>::GetL() const
{
    return LMS_Internal::LoadBE32(m_pk);
}

template <class HSS_PARAMS>
bool HSSPublicKey<HSS_PARAMS>::Validate(RandomNumberGenerator &rng, unsigned int level) const
{
    if (m_pk.size() != PUBLIC_KEY_SIZE)
        return false;

    // Verify L matches template parameter
    if (GetL() != HSS_PARAMS::L)
        return false;

    // Validate the embedded root LMS public key by delegating to LMSPublicKey
    typedef typename HSS_PARAMS::template LMSParamsAt<0> RootLMS_P;
    typedef typename HSS_PARAMS::template OTSParamsAt<0> RootOTS_P;
    typedef LMSPublicKey<RootLMS_P, RootOTS_P> RootLMSKeyType;

    try {
        RootLMSKeyType rootLmsKey;
        rootLmsKey.SetPublicKey(GetRootLMSPublicKey(), HSS_PARAMS::template LMSPublicKeySizeAt<0>());
        if (!rootLmsKey.Validate(rng, level))
            return false;
    } catch (const Exception &) {
        return false;
    }

    return true;
}

template <class HSS_PARAMS>
bool HSSPublicKey<HSS_PARAMS>::GetVoidValue(
    const char *name, const std::type_info &valueType, void *pValue) const
{
    CRYPTOPP_UNUSED(name); CRYPTOPP_UNUSED(valueType); CRYPTOPP_UNUSED(pValue);
    return false;
}

template <class HSS_PARAMS>
void HSSPublicKey<HSS_PARAMS>::AssignFrom(const NameValuePairs &source)
{
    CRYPTOPP_UNUSED(source);
}

template <class HSS_PARAMS>
void HSSPublicKey<HSS_PARAMS>::DEREncode(BufferedTransformation &bt) const
{
    // L and the root typecodes are zero on a default-constructed key.
    typedef typename HSS_PARAMS::template LMSParamsAt<0> RootLMS_P;
    typedef typename HSS_PARAMS::template OTSParamsAt<0> RootOTS_P;
    if (m_pk.size() != PUBLIC_KEY_SIZE ||
        GetL() != HSS_PARAMS::L ||
        LMS_Internal::LoadBE32(m_pk + 4) != RootLMS_P::TYPE_ID ||
        LMS_Internal::LoadBE32(m_pk + 8) != RootOTS_P::TYPE_ID)
        throw InvalidArgument("HSSPublicKey: invalid public key");

    // X.509 SubjectPublicKeyInfo (RFC 9802)
    // AlgorithmIdentifier parameters MUST be absent (not NULL)
    DERSequenceEncoder publicKeyInfo(bt);
        DERSequenceEncoder algorithm(publicKeyInfo);
            GetAlgorithmID().DEREncode(algorithm);
        algorithm.MessageEnd();

        DEREncodeBitString(publicKeyInfo, m_pk.begin(), PUBLIC_KEY_SIZE);
    publicKeyInfo.MessageEnd();
}

template <class HSS_PARAMS>
void HSSPublicKey<HSS_PARAMS>::BERDecode(BufferedTransformation &bt)
{
    // X.509 SubjectPublicKeyInfo (RFC 9802)
    SecByteBlock subjectPublicKey;

    BERSequenceDecoder publicKeyInfo(bt);
        BERSequenceDecoder algorithm(publicKeyInfo);
            OID oid(algorithm);
            if (oid != GetAlgorithmID())
                BERDecodeError();
        algorithm.MessageEnd();

        unsigned int unusedBits;
        BERDecodeBitString(publicKeyInfo, subjectPublicKey, unusedBits);
        if (unusedBits != 0 || subjectPublicKey.size() != PUBLIC_KEY_SIZE)
            BERDecodeError();

    publicKeyInfo.MessageEnd();

    SetPublicKey(subjectPublicKey.begin(), PUBLIC_KEY_SIZE);
}

// ******************** HSSPrivateKey ************************* //

template <class HSS_PARAMS>
void HSSPrivateKey<HSS_PARAMS>::SetPrivateKey(
    const byte *seed, size_t seedLen,
    const byte *identifier, size_t idLen)
{
    if (!seed || seedLen != SEED_SIZE)
        throw InvalidArgument("HSSPrivateKey: invalid seed length");
    if (!identifier || idLen != I_SIZE)
        throw InvalidArgument("HSSPrivateKey: invalid identifier length");
    m_seed.Assign(seed, seedLen);
    m_I.Assign(identifier, idLen);
}

template <class HSS_PARAMS>
void HSSPrivateKey<HSS_PARAMS>::GenerateRandom(
    RandomNumberGenerator &rng, const NameValuePairs &params)
{
    CRYPTOPP_UNUSED(params);
    SecByteBlock seed(SEED_SIZE), identifier(I_SIZE);
    rng.GenerateBlock(seed, SEED_SIZE);
    rng.GenerateBlock(identifier, I_SIZE);
    m_seed.swap(seed);
    m_I.swap(identifier);
}

template <class HSS_PARAMS>
void HSSPrivateKey<HSS_PARAMS>::MakePublicKey(HSSPublicKey<HSS_PARAMS> &pub) const
{
    using namespace LMS_Internal;

    if (m_seed.size() != SEED_SIZE || m_I.size() != I_SIZE)
        throw InvalidArgument("HSSPrivateKey: invalid private key");

    typedef typename HSS_PARAMS::template LMSParamsAt<0> RootLMS_P;
    typedef typename HSS_PARAMS::template OTSParamsAt<0> RootOTS_P;

    const OTSParams otsP = MakeOTSParams<RootOTS_P>();
    const LMSParams lmsP = MakeLMSParams<RootLMS_P>();

    const unsigned int m = RootLMS_P::M;
    const uint32_t numNodes = 2u * (1u << RootLMS_P::H);

    SecByteBlock tree(static_cast<size_t>(numNodes) * m);
    lms_compute_full_tree(tree, m_I, m_seed, lmsP, otsP);

    // Build HSS public key: L(4) + LMS public key
    SecByteBlock pkBuf(HSS_PARAMS::PublicKeySize());
    u32str(pkBuf, HSS_PARAMS::L);
    build_lms_public_key_bytes(pkBuf + 4, RootLMS_P::TYPE_ID, RootOTS_P::TYPE_ID,
                               m_I, tree + m, m);

    pub.SetPublicKey(pkBuf, HSS_PARAMS::PublicKeySize());

    SecureWipeBuffer(tree.data(), tree.size());
}

template <class HSS_PARAMS>
bool HSSPrivateKey<HSS_PARAMS>::Validate(
    RandomNumberGenerator &rng, unsigned int level) const
{
    CRYPTOPP_UNUSED(rng);
    CRYPTOPP_UNUSED(level);
    return m_seed.size() == SEED_SIZE && m_I.size() == I_SIZE;
}

template <class HSS_PARAMS>
bool HSSPrivateKey<HSS_PARAMS>::GetVoidValue(
    const char *name, const std::type_info &valueType, void *pValue) const
{
    CRYPTOPP_UNUSED(name); CRYPTOPP_UNUSED(valueType); CRYPTOPP_UNUSED(pValue);
    return false;
}

template <class HSS_PARAMS>
void HSSPrivateKey<HSS_PARAMS>::AssignFrom(const NameValuePairs &source)
{
    CRYPTOPP_UNUSED(source);
}

template <class HSS_PARAMS>
void HSSPrivateKey<HSS_PARAMS>::DEREncode(BufferedTransformation &bt) const
{
    if (m_seed.size() != SEED_SIZE || m_I.size() != I_SIZE)
        throw InvalidArgument("HSSPrivateKey: invalid private key");

    // Library PKCS#8 wrapping. Inner payload is SEED || I only;
    // level count and parameter types are carried by the template type.
    DERSequenceEncoder privateKeyInfo(bt);
        DEREncodeUnsigned<word32>(privateKeyInfo, 0);  // version 0

        DERSequenceEncoder algorithm(privateKeyInfo);
            GetAlgorithmID().DEREncode(algorithm);
        algorithm.MessageEnd();

        DERGeneralEncoder octetString(privateKeyInfo, OCTET_STRING);
            DERGeneralEncoder privateKey(octetString, OCTET_STRING);
                privateKey.Put(m_seed.begin(), SEED_SIZE);
                privateKey.Put(m_I.begin(), I_SIZE);
            privateKey.MessageEnd();
        octetString.MessageEnd();

    privateKeyInfo.MessageEnd();
}

template <class HSS_PARAMS>
void HSSPrivateKey<HSS_PARAMS>::BERDecode(BufferedTransformation &bt)
{
    const size_t privKeyLen = EnumToInt(SEED_SIZE) + EnumToInt(I_SIZE);

    SecByteBlock seed(SEED_SIZE);
    SecByteBlock identifier(I_SIZE);

    BERSequenceDecoder privateKeyInfo(bt);
        word32 version;
        BERDecodeUnsigned<word32>(privateKeyInfo, version, INTEGER, 0, 0);

        BERSequenceDecoder algorithm(privateKeyInfo);
            OID oid(algorithm);
            if (oid != GetAlgorithmID())
                BERDecodeError();
        algorithm.MessageEnd();

        BERGeneralDecoder octetString(privateKeyInfo, OCTET_STRING);
            BERGeneralDecoder privateKey(octetString, OCTET_STRING);
                if (!privateKey.IsDefiniteLength() ||
                    privateKey.RemainingLength() != privKeyLen)
                    BERDecodeError();
                privateKey.Get(seed.begin(), SEED_SIZE);
                privateKey.Get(identifier.begin(), I_SIZE);
            privateKey.MessageEnd();
        octetString.MessageEnd();

    privateKeyInfo.MessageEnd();

    SetPrivateKey(seed.begin(), SEED_SIZE, identifier.begin(), I_SIZE);
}

// ******************** HSSVerifier ************************* //

template <class HSS_PARAMS>
HSSVerifier<HSS_PARAMS>::HSSVerifier(const byte *publicKey, size_t len)
{
    m_key.SetPublicKey(publicKey, len);
}

template <class HSS_PARAMS>
bool HSSVerifier<HSS_PARAMS>::VerifyAndRestart(
    PK_MessageAccumulator &messageAccumulator) const
{
    using namespace LMS_Internal;

    LevelTable<HSS_PARAMS> levels;

    MessageAccumulatorType &accum =
        static_cast<MessageAccumulatorType&>(messageAccumulator);

    // The key's level count must match the parameter set. With the Nspk check
    // below, this gives Nspk + 1 == L (RFC 8554, Section 6.3).
    if (m_key.GetL() != HSS_PARAMS::L)
    {
        accum.Restart();
        return false;
    }

    const byte *sig = accum.signature();
    const byte *message = accum.data();
    const size_t messageLen = accum.size();

    SignatureCursor cursor = {sig, SIGNATURE_LENGTH, false};

    uint32_t Nspk = 0;
    if (!cursor.ReadU32(Nspk) || Nspk != HSS_PARAMS::L - 1)
    {
        accum.Restart();
        return false;
    }

    SecByteBlock currentKey;
    currentKey.Assign(m_key.GetRootLMSPublicKey(), levels.pubSize[0]);

    // Check the root key type IDs.
    if (LoadBE32(currentKey.data())     != levels.lms[0].type_id ||
        LoadBE32(currentKey.data() + 4) != levels.ots[0].type_id)
    {
        accum.Restart();
        return false;
    }

    for (uint32_t i = 0; i < Nspk; i++)
    {
        const byte *intermediateSig = cursor.ReadBlock(levels.sigSize[i]);
        if (!intermediateSig)
        {
            accum.Restart();
            return false;
        }

        const byte *childPubKey = cursor.ReadBlock(levels.pubSize[i + 1]);
        if (!childPubKey)
        {
            accum.Restart();
            return false;
        }

        // Child key must match the level i+1 LMS/OTS type IDs.
        if (LoadBE32(childPubKey)     != levels.lms[i + 1].type_id ||
            LoadBE32(childPubKey + 4) != levels.ots[i + 1].type_id)
        {
            accum.Restart();
            return false;
        }

        if (!lms_verify_signature_raw(currentKey, childPubKey, levels.pubSize[i + 1],
                                       intermediateSig, levels.lms[i], levels.ots[i]))
        {
            accum.Restart();
            return false;
        }

        currentKey.Assign(childPubKey, levels.pubSize[i + 1]);
    }

    const size_t finalSigSize = levels.sigSize[HSS_PARAMS::L - 1];
    if (!cursor.HasExactly(finalSigSize))
    {
        accum.Restart();
        return false;
    }
    const byte *finalSig = cursor.ReadBlock(finalSigSize);
    if (!finalSig)
    {
        accum.Restart();
        return false;
    }

    bool result = lms_verify_signature_raw(currentKey, message, messageLen,
                                            finalSig, levels.lms[HSS_PARAMS::L - 1],
                                            levels.ots[HSS_PARAMS::L - 1]);

    SecureWipeBuffer(currentKey.data(), currentKey.size());

    accum.Restart();
    return result;
}

// ******************** HSSSigner::DecomposeGlobalIndex ************************* //

template <class HSS_PARAMS>
void HSSSigner<HSS_PARAMS>::DecomposeGlobalIndex(uint64_t globalIndex,
                                                  uint32_t *perLevel,
                                                  unsigned int levels)
{
    CRYPTOPP_ASSERT(levels >= 1 && levels <= 4);
    CRYPTOPP_ASSERT(globalIndex < HSS_PARAMS::TotalSignatures());

    uint64_t leaves[HSS_PARAMS::L] = {};
    LevelLeaves<HSS_PARAMS>::Fill(leaves);

    uint64_t remaining = globalIndex;

    for (int i = static_cast<int>(levels) - 1; i >= 0; i--)
    {
        perLevel[i] = static_cast<uint32_t>(remaining % leaves[i]);
        remaining /= leaves[i];
    }
}

// ******************** HSSSigner ************************* //

template <class HSS_PARAMS>
HSSSigner<HSS_PARAMS>::HSSSigner(const PrivateKeyType &key, SignerStateStore &store)
    : m_rootKey(key), m_store(&store), m_levels(HSS_PARAMS::L), m_reconciled(false)
{
    // ReconcileState reads m_rootKey; reject an unset key at construction.
    if (!m_rootKey.Validate(NullRNG(), 0))
        throw InvalidArgument("HSSSigner: invalid private key");

    // Lazy: no caches built here. First SignMessage() calls ReconcileState().
    for (unsigned int i = 0; i < HSS_PARAMS::L; i++)
        m_levels[i].initialised = false;
}

template <class HSS_PARAMS>
void HSSSigner<HSS_PARAMS>::SignMessage(
    RandomNumberGenerator &rng,
    const byte *message, size_t messageLen,
    byte *signature)
{
    if (!signature)
        throw InvalidArgument(AlgorithmName() + ": signature buffer is null");
    if (!message && messageLen > 0)
        throw InvalidArgument(AlgorithmName() + ": message is null with non-zero length");
    if (!m_store)
        throw SignerStateIntegrityFailure(AlgorithmName() + ": state store is null");

    // Reserve global signing index (authoritative safety boundary)
    StateReservation reservation = m_store->ReserveNext();

    if (!reservation.IsValid())
        throw SignerStateIntegrityFailure(
            AlgorithmName() + ": invalid state reservation");

    if (reservation.LeafIndex() >= HSS_PARAMS::TotalSignatures())
        throw SignerStateIntegrityFailure(
            AlgorithmName() + ": state index out of range");

    uint64_t globalIndex = reservation.LeafIndex();

    uint32_t perLevel[HSS_PARAMS::L] = {};
    DecomposeGlobalIndex(globalIndex, perLevel, HSS_PARAMS::L);

    try
    {
        if (!m_reconciled)
        {
            ReconcileState(globalIndex);
            m_reconciled = true;
        }
        else
        {
            // Check subtree boundaries: if parent leaf changed, rebuild from that level
            for (unsigned int i = 0; i < HSS_PARAMS::L - 1; i++)
            {
                if (!m_levels[i + 1].initialised ||
                    perLevel[i] != m_levels[i + 1].childSubtreeId)
                {
                    BuildSubtreeChain(i + 1, perLevel);
                    break;  // cascade handled inside BuildSubtreeChain
                }
            }
        }

        // The caller's buffer is written only after the commit.
        SecByteBlock staged(SIGNATURE_LENGTH);
        ProduceSignature(rng, message, messageLen, staged, perLevel);
        m_store->CommitReservation(reservation);
        std::memcpy(signature, staged, staged.size());
    }
    catch (...)
    {
        m_reconciled = false;
        m_store->AbortReservation(reservation);
        throw;
    }
}

template <class HSS_PARAMS>
void HSSSigner<HSS_PARAMS>::ReconcileState(uint64_t globalIndex)
{
    using namespace LMS_Internal;

    typedef typename HSS_PARAMS::template LMSParamsAt<0> RootLMS_P;
    typedef typename HSS_PARAMS::template OTSParamsAt<0> RootOTS_P;

    const OTSParams otsP = MakeOTSParams<RootOTS_P>();
    const LMSParams lmsP = MakeLMSParams<RootLMS_P>();
    const unsigned int m = RootLMS_P::M;
    const unsigned int n = RootOTS_P::N;
    const uint32_t numNodes = 2u * (1u << RootLMS_P::H);

    uint32_t perLevel[HSS_PARAMS::L] = {};
    DecomposeGlobalIndex(globalIndex, perLevel, HSS_PARAMS::L);

    // Level 0: root - use root key material directly
    LevelState &root = m_levels[0];
    root.seed.Assign(m_rootKey.GetSeedBytePtr(), n);
    root.identifier.Assign(m_rootKey.GetIdentifierBytePtr(), 16);
    root.tree.resize(static_cast<size_t>(numNodes) * m);
    lms_compute_full_tree(root.tree, root.identifier, root.seed, lmsP, otsP);

    const size_t lmsPubSize = HSS_PARAMS::template LMSPublicKeySizeAt<0>();
    root.lmsPublicKey.resize(lmsPubSize);
    build_lms_public_key_bytes(root.lmsPublicKey, RootLMS_P::TYPE_ID, RootOTS_P::TYPE_ID,
                               root.identifier, root.tree + m, m);

    root.childSubtreeId = 0;  // unused for level 0
    root.parentSignatureOnChild.resize(0);  // root has no parent
    root.initialised = true;

    // Levels 1..L-1: derive from parent
    if (HSS_PARAMS::L > 1)
        BuildSubtreeChain(1, perLevel);
}

template <class HSS_PARAMS>
void HSSSigner<HSS_PARAMS>::BuildSubtreeChain(
    unsigned int fromLevel, const uint32_t *perLevel)
{
    using namespace LMS_Internal;

    // Level 0 is the root and has no parent.
    CRYPTOPP_ASSERT(fromLevel >= 1);
    if (fromLevel == 0)
        throw InvalidArgument("HSSSigner: invalid subtree level");

    LevelTable<HSS_PARAMS> levels;

    for (unsigned int level = fromLevel; level < HSS_PARAMS::L; level++)
    {
        LevelState &parent = m_levels[level - 1];
        LevelState &child = m_levels[level];
        uint32_t parentLeaf = perLevel[level - 1];

        const LMSParams &childLms = levels.lms[level];
        const OTSParams &childOts = levels.ots[level];
        const LMSParams &parentLms = levels.lms[level - 1];
        const OTSParams &parentOts = levels.ots[level - 1];

        const unsigned int m = childLms.m;
        const unsigned int n = childOts.n;
        const uint32_t numNodes = 2u * (1u << childLms.h);

        child.seed.resize(n);
        child.identifier.resize(16);
        derive_child_seed(child.seed, parent.identifier, parentLeaf,
                          parent.seed, n);
        derive_child_identifier(child.identifier, parent.identifier,
                                parentLeaf, parent.seed, n);

        child.tree.resize(static_cast<size_t>(numNodes) * m);
        lms_compute_full_tree(child.tree, child.identifier, child.seed,
                              childLms, childOts);

        child.lmsPublicKey.resize(levels.pubSize[level]);
        build_lms_public_key_bytes(child.lmsPublicKey, childLms.type_id,
                                   childOts.type_id, child.identifier,
                                   child.tree + m, m);

        child.parentSignatureOnChild.resize(levels.sigSize[level - 1]);
        byte *sig = child.parentSignatureOnChild;

        // LMS signature: q(4) + OTS_sig + LMS_type(4) + auth_path(h*m)
        u32str(sig, parentLeaf);

        // Deterministic C for intermediate signing (i=0xFFFD, library-internal).
        // Must be deterministic for restart-safe reconstruction. See lms_params.h.
        SecByteBlock C(parentOts.n);
        lmots_derive_chain_key(C, parent.identifier, parentLeaf,
                               static_cast<uint16_t>(0xFFFD), parent.seed,
                               parentOts.n);

        lmots_sign(sig + 4, child.lmsPublicKey, levels.pubSize[level],
                   parent.identifier, parentLeaf, parent.seed, C, parentOts);

        const size_t otsSigLen = parentOts.SigLen();
        u32str(sig + 4 + otsSigLen, parentLms.type_id);

        byte *authPathPos = sig + 4 + otsSigLen + 4;
        lms_extract_auth_path(authPathPos, parent.tree, parentLeaf, parentLms);
        if (!lms_check_auth_path(authPathPos, parent.tree, parentLeaf,
                                 parent.identifier, parentLms))
            throw Exception(Exception::OTHER_ERROR,
                AlgorithmName() + ": authentication path check failed");

        SecureWipeBuffer(C.data(), C.size());

        child.childSubtreeId = parentLeaf;
        child.initialised = true;
    }
}

template <class HSS_PARAMS>
void HSSSigner<HSS_PARAMS>::ProduceSignature(
    RandomNumberGenerator &rng,
    const byte *message, size_t messageLen,
    byte *signature, const uint32_t *perLevel)
{
    using namespace LMS_Internal;

    typedef typename HSS_PARAMS::template LMSParamsAt<HSS_PARAMS::L - 1> BottomLMS_P;
    typedef typename HSS_PARAMS::template OTSParamsAt<HSS_PARAMS::L - 1> BottomOTS_P;

    const OTSParams otsP = MakeOTSParams<BottomOTS_P>();
    const LMSParams lmsP = MakeLMSParams<BottomLMS_P>();
    const unsigned int n = BottomOTS_P::N;

    LevelTable<HSS_PARAMS> levels;

    size_t offset = 0;

    // Nspk = L - 1
    u32str(signature + offset, HSS_PARAMS::L - 1);
    offset += 4;

    // Each intermediate level carries the level-(k-1) signature over the
    // level-k public key.
    for (unsigned int level = 1; level < HSS_PARAMS::L; level++)
    {
        const LevelState &lvl = m_levels[level];
        const size_t parentSigSize = levels.sigSize[level - 1];
        const size_t childPubSize = levels.pubSize[level];
        CRYPTOPP_ASSERT(lvl.initialised);
        CRYPTOPP_ASSERT(lvl.parentSignatureOnChild.size() == parentSigSize);
        CRYPTOPP_ASSERT(lvl.lmsPublicKey.size() == childPubSize);

        std::memcpy(signature + offset, lvl.parentSignatureOnChild, parentSigSize);
        offset += parentSigSize;
        std::memcpy(signature + offset, lvl.lmsPublicKey, childPubSize);
        offset += childPubSize;
    }

    // Final: sign message with bottom-level LMS tree
    const unsigned int bottomLevel = HSS_PARAMS::L - 1;
    const LevelState &bottom = m_levels[bottomLevel];
    uint32_t q = perLevel[bottomLevel];

    byte *finalSig = signature + offset;

    // LMS signature: q(4) + OTS_sig + LMS_type(4) + auth_path(h*m)
    u32str(finalSig, q);

    // Generate the bottom-level LM-OTS randomiser.
    SecByteBlock C(n);
    rng.GenerateBlock(C, n);

    lmots_sign(finalSig + 4, message, messageLen,
               bottom.identifier, q, bottom.seed, C, otsP);

    const size_t otsSigLen = otsP.SigLen();
    u32str(finalSig + 4 + otsSigLen, BottomLMS_P::TYPE_ID);

    byte *authPathPos = finalSig + 4 + otsSigLen + 4;
    lms_extract_auth_path(authPathPos, bottom.tree, q, lmsP);
    if (!lms_check_auth_path(authPathPos, bottom.tree, q,
                             bottom.identifier, lmsP))
        throw Exception(Exception::OTHER_ERROR,
            AlgorithmName() + ": authentication path check failed");

    SecureWipeBuffer(C.data(), C.size());
}

// ******************** Explicit HSS Template Instantiations ************************* //

template class HSSPublicKey<HSS_SHA256_H5_W8_L1_Params>;
template class HSSPrivateKey<HSS_SHA256_H5_W8_L1_Params>;
template class HSSVerifier<HSS_SHA256_H5_W8_L1_Params>;
template class HSSSigner<HSS_SHA256_H5_W8_L1_Params>;

template class HSSPublicKey<HSS_SHA256_H10_W8_L1_Params>;
template class HSSPrivateKey<HSS_SHA256_H10_W8_L1_Params>;
template class HSSVerifier<HSS_SHA256_H10_W8_L1_Params>;
template class HSSSigner<HSS_SHA256_H10_W8_L1_Params>;

template class HSSPublicKey<HSS_SHA256_H5_W8_L2_Params>;
template class HSSPublicKey<HSS_SHA256_H10_W8_L2_Params>;

template class HSSPrivateKey<HSS_SHA256_H5_W8_L2_Params>;
template class HSSPrivateKey<HSS_SHA256_H10_W8_L2_Params>;

template class HSSVerifier<HSS_SHA256_H5_W8_L2_Params>;
template class HSSVerifier<HSS_SHA256_H10_W8_L2_Params>;

template class HSSSigner<HSS_SHA256_H5_W8_L2_Params>;
template class HSSSigner<HSS_SHA256_H10_W8_L2_Params>;

template class HSSPublicKey<HSS_SHA256_H5_W8_L3_Params>;
template class HSSPrivateKey<HSS_SHA256_H5_W8_L3_Params>;
template class HSSVerifier<HSS_SHA256_H5_W8_L3_Params>;
template class HSSSigner<HSS_SHA256_H5_W8_L3_Params>;

template class HSSPublicKey<HSS_SHA256_H5_W8_L4_Params>;
template class HSSPrivateKey<HSS_SHA256_H5_W8_L4_Params>;
template class HSSVerifier<HSS_SHA256_H5_W8_L4_Params>;
template class HSSSigner<HSS_SHA256_H5_W8_L4_Params>;

// RFC 8554 Appendix F TC2: H10/W4 root over H5/W8 bottom. Instantiate the
// public mixed-HSS typedef so all four HSS class templates link.
template class HSSPublicKey<HSS_SHA256_H10W4_H5W8_L2_Params>;
template class HSSPrivateKey<HSS_SHA256_H10W4_H5W8_L2_Params>;
template class HSSVerifier<HSS_SHA256_H10W4_H5W8_L2_Params>;
template class HSSSigner<HSS_SHA256_H10W4_H5W8_L2_Params>;

NAMESPACE_END  // CryptoPP
