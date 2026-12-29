// validat9.cpp - originally written and placed in the public domain by Wei Dai
//                CryptoPP::Test namespace added by JW in February 2017.
//                Source files split in July 2018 to expedite compiles.

#include <cryptopp/pch.h>

#define CRYPTOPP_ENABLE_NAMESPACE_WEAK 1

#include <cryptopp/cryptlib.h>
#include <cryptopp/cpu.h>
#include <cryptopp/validate.h>

#include <cryptopp/asn.h>
#include <cryptopp/oids.h>

#include <cryptopp/md2.h>
#include <cryptopp/md4.h>
#include <cryptopp/md5.h>

#include <cryptopp/sha.h>
#include <cryptopp/sha3.h>
#include <cryptopp/pssr.h>
#include <cryptopp/ripemd.h>
#include <cryptopp/whrlpool.h>

#include <cryptopp/rw.h>
#include <cryptopp/dsa.h>
#include <cryptopp/luc.h>
#include <cryptopp/rsa.h>
#include <cryptopp/esign.h>
#include <cryptopp/rabin.h>
#include <cryptopp/pubkey.h>
#include <cryptopp/eccrypto.h>

// Curve25519
#include <cryptopp/xed25519.h>
#include <cryptopp/donna.h>
#include <cryptopp/naclite.h>

#include <iostream>
#include <iomanip>
#include <sstream>
#include <vector>

// Aggressive stack checking with VS2005 SP1 and above.
#if (_MSC_FULL_VER >= 140050727)
# pragma strict_gs_check (on)
#endif

#if CRYPTOPP_MSC_VERSION
# pragma warning(disable: 4505 4355)
#endif

NAMESPACE_BEGIN(CryptoPP)
NAMESPACE_BEGIN(Test)

namespace {

// Valid signatures must be accepted. Signatures that are out of range or
// have the wrong length must be rejected.
template <class SIGNER, class VERIFIER>
bool TestSignatureBounds(const char *name, const SIGNER &signer, const VERIFIER &verifier)
{
	const Integer &n = verifier.GetKey().GetModulus();
	const Integer max = verifier.GetKey().MaxPreimage();
	const size_t length = verifier.SignatureLength();
	SecByteBlock signature(length), malformed(length+1);
	byte message[] = "test message";
	Integer s;
	bool pass = true, fail = true;

	// Find a signature s where s + n has the same length
	for (unsigned int i=0; i<256 && fail; ++i)
	{
		message[0] = (byte)i;
		signer.SignMessage(GlobalRNG(), message, sizeof(message), signature);
		s.Decode(signature, length);
		fail = (s + n).ByteCount() != length;
	}
	fail = fail || s > max || !verifier.VerifyMessage(message, sizeof(message), signature, length);
	pass = pass && !fail;

	std::cout << (fail ? "FAILED    " : "passed    ");
	std::cout << name << " valid signature\n";

	std::vector<Integer> values;
	values.push_back(Integer::Zero());
	values.push_back(max + 1);
	values.push_back(n);
	values.push_back(s + n);
	values.push_back(Integer::Power2(8*length) - 1);
	// RW and RSA-ISO sign with the smaller one of s and n - s
	if (max < n - 1)
		values.push_back(n - s);

	fail = false;
	for (size_t i=0; i<values.size(); ++i)
	{
		values[i].Encode(malformed, length);
		fail = verifier.VerifyMessage(message, sizeof(message), malformed, length) || fail;
	}
	pass = pass && !fail;

	std::cout << (fail ? "FAILED    " : "passed    ");
	std::cout << name << " signature out of range\n";

	s.Encode(malformed, length+1);
	fail = verifier.VerifyMessage(message, sizeof(message), malformed, length+1);
	fail = verifier.VerifyMessage(message, sizeof(message), signature, length-1) || fail;
	fail = verifier.VerifyMessage(message, sizeof(message), signature, 0) || fail;
	pass = pass && !fail;

	std::cout << (fail ? "FAILED    " : "passed    ");
	std::cout << name << " signature with wrong length\n";

	// A rejected signature must not stop the accumulator from being used again
	member_ptr<PK_MessageAccumulator> ma(verifier.NewVerificationAccumulator());
	verifier.InputSignature(*ma, malformed, length+1);
	ma->Update(message, sizeof(message));
	fail = verifier.VerifyAndRestart(*ma);
	verifier.InputSignature(*ma, signature, length);
	ma->Update(message, sizeof(message));
	fail = !verifier.VerifyAndRestart(*ma) || fail;
	pass = pass && !fail;

	std::cout << (fail ? "FAILED    " : "passed    ");
	std::cout << name << " verification after a rejected signature\n";

	// Message recovery takes the signature through the same checks
	if (verifier.MaxRecoverableLength() > 0)
	{
		SecByteBlock recovered(verifier.MaxRecoverableLength());
		signer.SignMessageWithRecovery(GlobalRNG(), message, sizeof(message), NULLPTR, 0, signature);
		s.Decode(signature, length);

		DecodingResult result = verifier.RecoverMessage(recovered, NULLPTR, 0, signature, length);
		fail = !result.isValidCoding || result.messageLength != sizeof(message) ||
			std::memcmp(recovered, message, sizeof(message)) != 0;
		pass = pass && !fail;

		std::cout << (fail ? "FAILED    " : "passed    ");
		std::cout << name << " recovery with valid signature\n";

		s.Encode(malformed, length+1);
		fail = verifier.RecoverMessage(recovered, NULLPTR, 0, malformed, length+1).isValidCoding;
		fail = verifier.RecoverMessage(recovered, NULLPTR, 0, signature, length-1).isValidCoding || fail;
		if (max < n - 1)
		{
			(n - s).Encode(malformed, length);
			fail = verifier.RecoverMessage(recovered, NULLPTR, 0, malformed, length).isValidCoding || fail;
		}
		pass = pass && !fail;

		std::cout << (fail ? "FAILED    " : "passed    ");
		std::cout << name << " recovery with malformed signature\n";
	}

	return pass;
}

}  // namespace

bool ValidateRSA_Sign()
{
	// Must be large enough for RSA-3072 to test SHA3_256
	byte out[256];
	bool pass = true, fail;

	{
		const char plain[] = "Everyone gets Friday off.";
		const byte signature[] =
			"\x05\xfa\x6a\x81\x2f\xc7\xdf\x8b\xf4\xf2\x54\x25\x09\xe0\x3e\x84"
			"\x6e\x11\xb9\xc6\x20\xbe\x20\x09\xef\xb4\x40\xef\xbc\xc6\x69\x21"
			"\x69\x94\xac\x04\xf3\x41\xb5\x7d\x05\x20\x2d\x42\x8f\xb2\xa2\x7b"
			"\x5c\x77\xdf\xd9\xb1\x5b\xfc\x3d\x55\x93\x53\x50\x34\x10\xc1\xe1";

		FileSource keys(DataDir("TestData/rsa512a.dat").c_str(), true, new HexDecoder);
		Weak::RSASSA_PKCS1v15_MD2_Signer rsaPriv(keys);
		Weak::RSASSA_PKCS1v15_MD2_Verifier rsaPub(rsaPriv);

		size_t signatureLength = rsaPriv.SignMessage(GlobalRNG(), (byte *)plain, strlen(plain), out);
		CRYPTOPP_ASSERT(signatureLength <= sizeof(out));
		fail = std::memcmp(signature, out, signatureLength) != 0;
		pass = pass && !fail;

		std::cout << (fail ? "FAILED    " : "passed    ");
		std::cout << "signature check against test vector\n";

		fail = !rsaPub.VerifyMessage((byte *)plain, strlen(plain), out, signatureLength);
		pass = pass && !fail;

		std::cout << (fail ? "FAILED    " : "passed    ");
		std::cout << "verification check against test vector\n";

		out[10]++;
		fail = rsaPub.VerifyMessage((byte *)plain, strlen(plain), out, signatureLength);
		pass = pass && !fail;

		std::cout << (fail ? "FAILED    " : "passed    ");
		std::cout << "invalid signature verification\n";

		// The signature must be less than the modulus, RFC 8017, Section 5.2.2
		const Integer s(signature, signatureLength);
		const Integer sn = s + rsaPub.GetKey().GetModulus();
		fail = sn.ByteCount() != signatureLength;
		pass = pass && !fail;

		std::cout << (fail ? "FAILED    " : "passed    ");
		std::cout << "signature plus modulus length\n";

		sn.Encode(out, signatureLength);
		fail = rsaPub.VerifyMessage((byte *)plain, strlen(plain), out, signatureLength);
		pass = pass && !fail;

		std::cout << (fail ? "FAILED    " : "passed    ");
		std::cout << "signature plus modulus verification\n";

		// The signature must have the length of the modulus, RFC 8017, Section 8.2.2
		s.Encode(out, signatureLength+1);
		fail = rsaPub.VerifyMessage((byte *)plain, strlen(plain), out, signatureLength+1);
		pass = pass && !fail;

		std::cout << (fail ? "FAILED    " : "passed    ");
		std::cout << "signature with leading zero verification\n";
	}
	/////
	{
		const char plain[] = "Everyone gets Friday off.";
		const byte signature[] =
			"\x2e\x87\xda\x1f\xe4\xda\x1d\x7a\xb7\xf2\x42\x36\xe9\xc0\x4e\xab\x3f\x03\x71\xe1"
			"\x2b\xc5\x3c\xbf\x21\x21\xa8\xd6\x28\xb0\x08\xfd\x9c\xf6\x94\xbd\x37\x32\xda\xfc"
			"\x42\x1c\x8e\xdb\x8a\x81\x90\x46\x45\xb4\xde\x9e\xce\x90\xfe\xa1\xfd\xbc\x5a\xce"
			"\xca\x59\x89\x93\xc0\x0f\x2f\xf1\x13\xb0\xf5\x3d\xa3\x9a\x85\xb7\x40\xd9\x34\x88"
			"\x29\xb2\x4a\x0f\x9b\xbe\x22\x3a\x5b\x54\x51\xb7\xf0\x10\x72\x50\xc4\x2a\xe9\xe4"
			"\xc3\x82\xeb\x32\x33\x14\xb6\xf2\x7b\x30\x7a\xbf\xc2\xf3\x0f\x4d\x72\xa0\x8d\xa1"
			"\xc6\xce\xd0\xa3\x3c\xf7\x23\x4b\xb7\x2c\x5e\xca\x83\x01\xc7\x5c\xd5\xd0\xd1\x94"
			"\x43\xf0\xad\xa2\xe6\x72\x2b\x13\x39\xb2\x4b\x25\x91\x3a\x4f\x53\x05\x00\x8c\xc7"
			"\xcf\x4f\x11\x64\xe6\xf4\x1a\x4d\x90\x7e\xf1\xfe\xed\xec\x8d\xbb\x00\x31\x2e\x03"
			"\xbe\x87\x84\x60\xfb\x5e\xef\x9d\x18\x2c\x28\x3d\xaa\x67\x80\xa3\x62\x07\x06\x5e"
			"\xce\xee\x3b\xd0\x78\xb5\x98\x38\x1e\xe8\x62\x19\x9c\xc3\xd4\xf7\xc2\xc5\x00\xf0"
			"\xeb\x89\x65\x53\x35\xe7\x13\x7e\xbb\x26\xb0\x76\x9c\xf2\x80\xaa\xe1\xb1\x0a\xa6"
			"\x47\xfc\x5f\xe0\x7f\x82\xd7\x83\x41\xc3\x50\xa1\xe0\x0e\x1a\xe4";

		FileSource keys(DataDir("TestData/rsa2048a.dat").c_str(), true, new HexDecoder);
		RSASS<PKCS1v15, SHA3_256>::Signer rsaPriv(keys);
		RSASS<PKCS1v15, SHA3_256>::Verifier rsaPub(rsaPriv);

		size_t signatureLength = rsaPriv.SignMessage(GlobalRNG(), (byte *)plain, strlen(plain), out);
		CRYPTOPP_ASSERT(signatureLength <= sizeof(out));
		fail = std::memcmp(signature, out, signatureLength) != 0;
		pass = pass && !fail;

		std::cout << (fail ? "FAILED    " : "passed    ");
		std::cout << "signature check against test vector\n";

		fail = !rsaPub.VerifyMessage((byte *)plain, strlen(plain), out, signatureLength);
		pass = pass && !fail;

		std::cout << (fail ? "FAILED    " : "passed    ");
		std::cout << "verification check against test vector\n";

		out[10]++;
		fail = rsaPub.VerifyMessage((byte *)plain, strlen(plain), out, signatureLength);
		pass = pass && !fail;

		std::cout << (fail ? "FAILED    " : "passed    ");
		std::cout << "invalid signature verification\n";
	}
	/////
	{
		FileSource keys(DataDir("TestData/rsa1024.dat").c_str(), true, new HexDecoder);
		RSASS<PSS, SHA256>::Signer rsaPriv(keys);
		RSASS<PSS, SHA256>::Verifier rsaPub(rsaPriv);
		pass = TestSignatureBounds("RSA-PSS", rsaPriv, rsaPub) && pass;
	}
	{
		FileSource keys(DataDir("TestData/rsa1024.dat").c_str(), true, new HexDecoder);
		RSASS_ISO<SHA256>::Signer rsaPriv(keys);
		RSASS_ISO<SHA256>::Verifier rsaPub(rsaPriv);
		pass = TestSignatureBounds("RSA-ISO", rsaPriv, rsaPub) && pass;
	}

	return pass;
}

bool ValidateNR()
{
	std::cout << "\nNR validation suite running...\n\n";
	bool pass = true;
	{
		FileSource f(DataDir("TestData/nr2048.dat").c_str(), true, new HexDecoder);
		NR<SHA1>::Signer privS(f);
		privS.AccessKey().Precompute();
		NR<SHA1>::Verifier pubS(privS);

		pass = SignatureValidate(privS, pubS) && pass;
	}
	{
		std::cout << "Generating new signature key..." << std::endl;
		NR<SHA1>::Signer privS(GlobalRNG(), 256);
		NR<SHA1>::Verifier pubS(privS);

		pass = SignatureValidate(privS, pubS) && pass;
	}
	return pass;
}

namespace {

std::string DSADerSignature(const Integer &r, const Integer &s)
{
	std::string der;
	StringSink sink(der);
	DERSequenceEncoder seq(sink);
	r.DEREncode(seq);
	s.DEREncode(seq);
	seq.MessageEnd();
	return der;
}

// True if the conversion returns 0 and writes nothing.
bool DSAConvertRefused(size_t outSize, DSASignatureFormat to, const std::string &in, DSASignatureFormat from)
{
	std::vector<byte> out(outSize + 1, 0xA5);
	const size_t ret = DSAConvertSignatureFormat(&out[0], outSize, to,
		(const byte *)in.data(), in.size(), from);
	for (size_t i = 0; i < out.size(); ++i)
		if (out[i] != 0xA5) return false;
	return ret == 0;
}

std::string DSAConvert(size_t outSize, DSASignatureFormat to, const std::string &in, DSASignatureFormat from)
{
	std::vector<byte> out(outSize + 1);
	const size_t ret = DSAConvertSignatureFormat(&out[0], outSize, to,
		(const byte *)in.data(), in.size(), from);
	return std::string((const char *)&out[0], ret);
}

bool TestDSAConvertSignatureFormat()
{
	bool pass = true;

	try
	{
		// r = 1 and s = 0x80FF in every format.
		const std::string p1363("\x00\x01\x80\xFF", 4);
		const std::string der("\x30\x08\x02\x01\x01\x02\x03\x00\x80\xFF", 10);
		const std::string pgp("\x00\x01\x01\x00\x10\x80\xFF", 7);

		pass = DSAConvert(64, DSA_DER, p1363, DSA_P1363) == der && pass;
		pass = DSAConvert(64, DSA_OPENPGP, p1363, DSA_P1363) == pgp && pass;
		pass = DSAConvert(4, DSA_P1363, der, DSA_DER) == p1363 && pass;
		pass = DSAConvert(4, DSA_P1363, pgp, DSA_OPENPGP) == p1363 && pass;
		pass = DSAConvert(64, DSA_OPENPGP, der, DSA_DER) == pgp && pass;
		pass = DSAConvert(64, DSA_DER, pgp, DSA_OPENPGP) == der && pass;

		// Signature-sized values, with a leading zero byte and with the top bit set.
		const size_t sizes[] = { 40, 64 };
		for (size_t i = 0; i < 2; ++i)
		{
			std::string sig(sizes[i], '\x5A');
			sig[0] = '\x00';
			sig[sizes[i]/2] = '\xF1';
			const std::string viaDer = DSAConvert(128, DSA_DER, sig, DSA_P1363);
			const std::string viaPgp = DSAConvert(128, DSA_OPENPGP, viaDer, DSA_DER);
			pass = !viaDer.empty() && !viaPgp.empty() && pass;
			pass = DSAConvert(sizes[i], DSA_P1363, viaDer, DSA_DER) == sig && pass;
			pass = DSAConvert(sizes[i], DSA_P1363, viaPgp, DSA_OPENPGP) == sig && pass;
		}

		// An exact fit converts. One byte less writes nothing.
		pass = DSAConvert(10, DSA_DER, p1363, DSA_P1363) == der && pass;
		pass = DSAConvert(7, DSA_OPENPGP, p1363, DSA_P1363) == pgp && pass;
		pass = DSAConvertRefused(9, DSA_DER, p1363, DSA_P1363) && pass;
		pass = DSAConvertRefused(6, DSA_OPENPGP, p1363, DSA_P1363) && pass;
		pass = DSAConvertRefused(0, DSA_DER, p1363, DSA_P1363) && pass;
		pass = DSAConvertRefused(0, DSA_P1363, der, DSA_DER) && pass;

		// A component wider than its P1363 field.
		const Integer wide = Integer::Power2(160) + Integer::One();
		pass = DSAConvertRefused(40, DSA_P1363, DSADerSignature(wide, 5), DSA_DER) && pass;
		pass = DSAConvertRefused(40, DSA_P1363, DSADerSignature(5, wide), DSA_DER) && pass;
		pass = DSAConvert(42, DSA_P1363, DSADerSignature(wide, 5), DSA_DER).size() == 42 && pass;

		// Negative components.
		pass = DSAConvertRefused(40, DSA_P1363, DSADerSignature(-1, 5), DSA_DER) && pass;
		pass = DSAConvertRefused(40, DSA_P1363, DSADerSignature(5, -1), DSA_DER) && pass;
		pass = DSAConvertRefused(64, DSA_OPENPGP, DSADerSignature(-1, 5), DSA_DER) && pass;

		// P1363 lengths that do not split into two fields.
		pass = DSAConvertRefused(64, DSA_DER, std::string(41, '\x11'), DSA_P1363) && pass;
		pass = DSAConvertRefused(64, DSA_DER, std::string(), DSA_P1363) && pass;
		pass = DSAConvertRefused(41, DSA_P1363, DSADerSignature(5, 7), DSA_DER) && pass;

		// A value with more bits than an OpenPGP MPI header can state.
		const std::string huge(2*8192, '\xFF');
		pass = DSAConvertRefused(2*8192+16, DSA_OPENPGP, huge, DSA_P1363) && pass;
		pass = DSAConvert(2*8192+16, DSA_DER, huge, DSA_P1363).size() > 2*8192 && pass;

		// BER input stays accepted: long-form length, padded integers, trailing bytes.
		const std::string ber("\x30\x81\x08\x02\x02\x00\x01\x02\x02\x00\x02", 11);
		pass = DSAConvert(4, DSA_P1363, ber, DSA_DER) == std::string("\x00\x01\x00\x02", 4) && pass;
		pass = DSAConvert(4, DSA_P1363, der + std::string(2, '\x7E'), DSA_DER) == p1363 && pass;

		// A zero component is converted. The verifier rejects it.
		const std::string zero("\x00\x00\x00\x05", 4);
		const std::string zeroDer("\x30\x06\x02\x01\x00\x02\x01\x05", 8);
		pass = DSAConvert(64, DSA_DER, zero, DSA_P1363) == zeroDer && pass;
		pass = DSAConvert(4, DSA_P1363, zeroDer, DSA_DER) == zero && pass;
	}
	catch (const Exception&)
	{
		pass = false;
	}

	// Malformed input throws.
	bool threw = false;
	try
	{
		DSAConvert(40, DSA_P1363, std::string("\x30\x08\x02\x01\x01", 5), DSA_DER);
	}
	catch (const BERDecodeErr&)
	{
		threw = true;
	}
	pass = threw && pass;

	std::cout << (pass ? "passed    " : "FAILED    ");
	std::cout << "signature format conversion\n";

	return pass;
}

}  // namespace

bool ValidateDSA(bool thorough)
{
	std::cout << "\nDSA validation suite running...\n\n";

	bool pass = true;
	FileSource fs1(DataDir("TestData/dsa1024.dat").c_str(), true, new HexDecoder);
	DSA::Signer priv(fs1);
	DSA::Verifier pub(priv);
	FileSource fs2(DataDir("TestData/dsa1024b.dat").c_str(), true, new HexDecoder);
	DSA::Verifier pub1(fs2);
	CRYPTOPP_ASSERT(pub.GetKey() == pub1.GetKey());
	pass = SignatureValidate(priv, pub, thorough) && pass;
	pass = TestDSAConvertSignatureFormat() && pass;

	return pass;
}

bool ValidateLUC_Sign()
{
	FileSource f(DataDir("TestData/luc1024.dat").c_str(), true, new HexDecoder);
	LUCSSA_PKCS1v15_SHA_Signer priv(f);
	LUCSSA_PKCS1v15_SHA_Verifier pub(priv);
	bool pass = SignatureValidate(priv, pub);
	return TestSignatureBounds("LUC", priv, pub) && pass;
}

bool ValidateLUC_DL_Sign()
{
	std::cout << "\nLUC-HMP validation suite running...\n\n";

	FileSource f(DataDir("TestData/lucs512.dat").c_str(), true, new HexDecoder);
	LUC_HMP<SHA1>::Signer privS(f);
	LUC_HMP<SHA1>::Verifier pubS(privS);
	return SignatureValidate(privS, pubS);
}

bool ValidateRabin_Sign()
{
	FileSource f(DataDir("TestData/rabi1024.dat").c_str(), true, new HexDecoder);
	RabinSS<PSSR, SHA1>::Signer priv(f);
	RabinSS<PSSR, SHA1>::Verifier pub(priv);
	bool pass = SignatureValidate(priv, pub);
	return TestSignatureBounds("Rabin", priv, pub) && pass;
}

bool ValidateRW()
{
	std::cout << "\nRW validation suite running...\n\n";

	FileSource f(DataDir("TestData/rw1024.dat").c_str(), true, new HexDecoder);
	RWSS<PSSR, SHA1>::Signer priv(f);
	RWSS<PSSR, SHA1>::Verifier pub(priv);

	bool pass = SignatureValidate(priv, pub);
	return TestSignatureBounds("RW", priv, pub) && pass;
}

bool ValidateECP_Sign()
{
	ECDSA<ECP, SHA1>::Signer spriv(GlobalRNG(), ASN1::secp192r1());
	ECDSA<ECP, SHA1>::Verifier spub(spriv);
	ByteQueue bq;
	spriv.GetKey().DEREncode(bq);
	spub.AccessKey().AccessGroupParameters().SetEncodeAsOID(true);
	spub.GetKey().DEREncode(bq);
	spriv.AccessKey().BERDecode(bq);
	spub.AccessKey().BERDecode(bq);

	spriv.AccessKey().Precompute();
	ByteQueue queue;
	spriv.AccessKey().SavePrecomputation(queue);
	spriv.AccessKey().LoadPrecomputation(queue);

	return SignatureValidate(spriv, spub);
}

bool ValidateEC2N_Sign()
{
	// DEREncode() changed to Save() at Issue 569.
	ECDSA<EC2N, SHA1>::Signer spriv(GlobalRNG(), ASN1::sect193r1());
	ECDSA<EC2N, SHA1>::Verifier spub(spriv);
	ByteQueue bq;
	spriv.AccessMaterial().Save(bq);
	spub.AccessKey().AccessGroupParameters().SetEncodeAsOID(true);
	spub.AccessMaterial().Save(bq);
	spriv.AccessMaterial().Load(bq);
	spub.AccessMaterial().Load(bq);

	spriv.AccessKey().Precompute();
	ByteQueue queue;
	spriv.AccessKey().SavePrecomputation(queue);
	spriv.AccessKey().LoadPrecomputation(queue);

	return SignatureValidate(spriv, spub);
}

bool ValidateECDSA()
{
	std::cout << "\nECDSA validation suite running...\n\n";

	// from Sample Test Vectors for P1363
	GF2NT gf2n(191, 9, 0);
	const byte a[]="\x28\x66\x53\x7B\x67\x67\x52\x63\x6A\x68\xF5\x65\x54\xE1\x26\x40\x27\x6B\x64\x9E\xF7\x52\x62\x67";
	const byte b[]="\x2E\x45\xEF\x57\x1F\x00\x78\x6F\x67\xB0\x08\x1B\x94\x95\xA3\xD9\x54\x62\xF5\xDE\x0A\xA1\x85\xEC";
	EC2N ec(gf2n, PolynomialMod2(a,24), PolynomialMod2(b,24));

	EC2N::Point P;
	bool result = ec.DecodePoint(P, (byte *)"\x04\x36\xB3\xDA\xF8\xA2\x32\x06\xF9\xC4\xF2\x99\xD7\xB2\x1A\x9C\x36\x91\x37\xF2\xC8\x4A\xE1\xAA\x0D"
		"\x76\x5B\xE7\x34\x33\xB3\xF9\x5E\x33\x29\x32\xE7\x0E\xA2\x45\xCA\x24\x18\xEA\x0E\xF9\x80\x18\xFB", ec.EncodedPointSize());
	CRYPTOPP_ASSERT(result); CRYPTOPP_UNUSED(result);

	Integer n("40000000000000000000000004a20e90c39067c893bbb9a5H");
	Integer d("340562e1dda332f9d2aec168249b5696ee39d0ed4d03760fH");
	EC2N::Point Q(ec.Multiply(d, P));
	ECDSA<EC2N, SHA1>::Signer priv(ec, P, n, d);
	ECDSA<EC2N, SHA1>::Verifier pub(priv);

	Integer h("A9993E364706816ABA3E25717850C26C9CD0D89DH");
	Integer k("3eeace72b4919d991738d521879f787cb590aff8189d2b69H");
	const byte sig[]="\x03\x8e\x5a\x11\xfb\x55\xe4\xc6\x54\x71\xdc\xd4\x99\x84\x52\xb1\xe0\x2d\x8a\xf7\x09\x9b\xb9\x30"
		"\x0c\x9a\x08\xc3\x44\x68\xc2\x44\xb4\xe5\xd6\xb2\x1b\x3c\x68\x36\x28\x07\x41\x60\x20\x32\x8b\x6e";
	Integer r(sig, 24);
	Integer s(sig+24, 24);

	Integer rOut, sOut;
	bool fail, pass=true;

	priv.RawSign(k, h, rOut, sOut);
	fail = (rOut != r) || (sOut != s);
	pass = pass && !fail;

	std::cout << (fail ? "FAILED    " : "passed    ");
	std::cout << "signature check against test vector\n";

	fail = !pub.VerifyMessage((byte *)"abc", 3, sig, sizeof(sig));
	pass = pass && !fail;

	std::cout << (fail ? "FAILED    " : "passed    ");
	std::cout << "verification check against test vector\n";

	fail = pub.VerifyMessage((byte *)"xyz", 3, sig, sizeof(sig));
	pass = pass && !fail;

	pass = SignatureValidate(priv, pub) && pass;

	return pass;
}

bool ValidateECDSA_RFC6979()
{
	std::cout << "\nRFC6979 deterministic ECDSA validation suite running...\n\n";

	DL_Algorithm_ECDSA_RFC6979<ECP, SHA256> sign;

	const Integer x("09A4D6792295A7F730FC3F2B49CBC0F62E862272Fh");
	const Integer e("AF2BDBE1AA9B6EC1E2ADE1D694F41FC71A831D0268E9891562113D8A62ADD1BFh");
	const Integer q("4000000000000000000020108A2E0CC0D99F8A5EFh");
	const Integer k("23AF4074C90A02B3FE61D286D5C87F425E6BDD81Bh");
	const Integer &k_out = sign.GenerateRandom(x, q, e);

	bool pass  = (k_out == k);

	std::cout << (pass ? "passed    " : "FAILED    ");
	std::cout << "deterministic k generation against test vector\n";

	return pass;
}

// from http://www.teletrust.de/fileadmin/files/oid/ecgdsa_final.pdf
// ValidateECGDSA split into standard and thorough due to GH #1134
bool ValidateECGDSAStandard()
{
	bool fail, pass=true;

	// 2.4.1 Examples of ECGDSA over GF(p) with the hash function SHA-1 (p. 19)
	{
		const OID oid = ASN1::brainpoolP192r1();
		DL_GroupParameters_EC<ECP> params(oid);
		Integer x("0x 80F2425E 89B4F585 F27F3536 ED834D68 E3E492DE 08FE84B9");
		ECGDSA<ECP, SHA1>::Signer signer(params, x);
		ECGDSA<ECP, SHA1>::Verifier verifier(signer);

		Integer e("0x 00000000 CF00CD42 CAA80DDF 8DDEBDFD 32F2DA15 11B53F29");
		Integer k("0x 22C17C2A 367DD85A B8A365ED 06F19C43 F9ED1834 9A9BC044");

		Integer r, s;
		signer.RawSign(k, e, r, s);

		Integer rExp("0x 2D017BE7 F117FF99 4ED6FC63 CA5B4C7A 0430E9FA 095DAFC4");
		Integer sExp("0x 18FD604E 5F00F55B 3585C052 8C319A2B 05B8F2DD EE9CF1A6");

		fail = (r != rExp) || (s != sExp);
		pass = pass && !fail;

		const byte msg[] = "Example of ECGDSA with the hash function SHA-1";
		const size_t len = strlen((char*)msg);

		const size_t maxLength = signer.MaxSignatureLength();
		SecByteBlock signature(maxLength);
		r.Encode(signature+          0, maxLength/2);
		s.Encode(signature+maxLength/2, maxLength/2);

		fail = !verifier.VerifyMessage(msg, len, signature, signature.size());
		pass = pass && !fail;

		std::cout << (fail ? "FAILED    " : "passed    ");
		std::cout << "brainpoolP192r1 using SHA-1\n";

		fail = !SignatureValidate(signer, verifier);
		pass = pass && !fail;
	}

	// 2.4.1 Examples of ECGDSA over GF(p) with the hash function SHA-224 (p. 23)
	{
		const OID oid = ASN1::brainpoolP320r1();
		DL_GroupParameters_EC<ECP> params(oid);
		Integer x("0x 48683594 5A3A284F FC52629A D48D8F37 F4B2E993 9C52BC72 362A9961 40192AEF 7D2AAFF0 C73A51C5");
		ECGDSA<ECP, SHA224>::Signer signer(params, x);
		ECGDSA<ECP, SHA224>::Verifier verifier(signer);

		Integer e("0x 00000000 00000000 00000000 92AE8A0E 8D08EADE E9426378 714FF3E0 1957587D 2876FA70 D40E3144");
		Integer k("0x C70BC00A 77AD7872 5D36CEEC 27D6F956 FB546EEF 6DC90E35 31452BD8 7ECE8A4A 7AD730AD C299D81B");

		Integer r, s;
		signer.RawSign(k, e, r, s);

		Integer rExp("0x 3C925969 FAB22F7A E7B8CC5D 50CB0867 DFDB2CF4 FADA3D49 0DF75D72 F7563186 419494C9 8F9C82A6");
		Integer sExp("0x 6EA191CA 0D468AC3 E9568768 9338357C 7D0BACB3 F1D87E0D EC05F635 B7ADB842 75AA0086 60F812CF");

		fail = (r != rExp) || (s != sExp);
		pass = pass && !fail;

		const byte msg[] = "Example of ECGDSA with the hash function SHA-224";
		const size_t len = strlen((char*)msg);

		const size_t maxLength = signer.MaxSignatureLength();
		SecByteBlock signature(maxLength);
		r.Encode(signature+          0, maxLength/2);
		s.Encode(signature+maxLength/2, maxLength/2);

		fail = !verifier.VerifyMessage(msg, len, signature, signature.size());
		pass = pass && !fail;

		std::cout << (fail ? "FAILED    " : "passed    ");
		std::cout << "brainpoolP320r1 using SHA-224\n";

		fail = !SignatureValidate(signer, verifier);
		pass = pass && !fail;
	}

	// 2.4.1 Examples of ECGDSA over GF(p) with the hash function SHA-256 (p. 27)
	{
		const OID oid = ASN1::brainpoolP320r1();
		DL_GroupParameters_EC<ECP> params(oid);
		Integer x("0x 48683594 5A3A284F FC52629A D48D8F37 F4B2E993 9C52BC72 362A9961 40192AEF 7D2AAFF0 C73A51C5");
		ECGDSA<ECP, SHA256>::Signer signer(params, x);
		ECGDSA<ECP, SHA256>::Verifier verifier(signer);

		Integer e("0x 00000000 00000000 37ED8AA9 4AE667DB BB753330 E050EB8E 12195807 ECDC4FB1 0E0662B4 22C219D7");
		Integer k("0x C70BC00A 77AD7872 5D36CEEC 27D6F956 FB546EEF 6DC90E35 31452BD8 7ECE8A4A 7AD730AD C299D81B");

		Integer r, s;
		signer.RawSign(k, e, r, s);

		Integer rExp("0x 3C925969 FAB22F7A E7B8CC5D 50CB0867 DFDB2CF4 FADA3D49 0DF75D72 F7563186 419494C9 8F9C82A6");
		Integer sExp("0x 24370797 A9D11717 BBBB2B76 2E08ECD0 7DD7E033 F544E47C BF3C6D16 FD90B51D CC2E4DD8 E6ECD8CD");

		fail = (r != rExp) || (s != sExp);
		pass = pass && !fail;

		const byte msg[] = "Example of ECGDSA with the hash function SHA-256";
		const size_t len = strlen((char*)msg);

		const size_t maxLength = signer.MaxSignatureLength();
		SecByteBlock signature(maxLength);
		r.Encode(signature+          0, maxLength/2);
		s.Encode(signature+maxLength/2, maxLength/2);

		fail = !verifier.VerifyMessage(msg, len, signature, signature.size());
		pass = pass && !fail;

		std::cout << (fail ? "FAILED    " : "passed    ");
		std::cout << "brainpoolP320r1 using SHA-256\n";

		fail = !SignatureValidate(signer, verifier);
		pass = pass && !fail;
	}

	// 2.4.1 Examples of ECGDSA over GF(p) with the hash function SHA-384 (p. 34)
	{
		const OID oid = ASN1::brainpoolP512r1();
		DL_GroupParameters_EC<ECP> params(oid);
		Integer x("0x 92006A98 8AF96D91 57AADCF8 62716962 7CE2ECC4 C58ECE5C 1A0A8642 11AB764C 04236FA0 160857A7 8E71CCAE 4D79D52E 5A69A457 8AF50658 1F598FA9 B4F7DA68");
		ECGDSA<ECP, SHA384>::Signer signer(params, x);
		ECGDSA<ECP, SHA384>::Verifier verifier(signer);

		Integer e("0x 00000000 00000000 00000000 00000000 68FEAB7D 8BF8A779 4466E447 5959946B 2136C084 A86090CA 8070C980 68B1250D 88213190 6B7E0CB8 475F9054 E9290C2E");
		Integer k("0x 6942B01D 5901BEC1 506BB874 9618E22E C0FCD7F3 5159D51E D53BA77A 78752128 A58232AD 8E0E021A FDE1477F F4C74FDF FE88AE2D 15D89B56 F6D73C03 77631D2B");

		Integer r, s;
		signer.RawSign(k, e, r, s);

		Integer rExp("0x 0104918B 2B32B1A5 49BD43C3 0092953B 4164CA01 A1A97B5B 0756EA06 3AC16B41 B88A1BAB 4538CD7D 8466180B 3E3F5C86 46AC4A45 F564E9B6 8FEE72ED 00C7AC48");
		Integer sExp("0x 3D233E9F D9EB152E 889F4F7C F325B464 0894E5EA 44C51443 54305CD4 BF70D234 8257C2DB E06C5544 92CE9FDD 6861A565 77B53E5E E80E6062 31A4CF06 8FA1EC21");

		fail = (r != rExp) || (s != sExp);
		pass = pass && !fail;

		const byte msg[] = "Example of ECGDSA with the hash function SHA-384";
		const size_t len = strlen((char*)msg);

		const size_t maxLength = signer.MaxSignatureLength();
		SecByteBlock signature(maxLength);
		r.Encode(signature+          0, maxLength/2);
		s.Encode(signature+maxLength/2, maxLength/2);

		fail = !verifier.VerifyMessage(msg, len, signature, signature.size());
		pass = pass && !fail;

		std::cout << (fail ? "FAILED    " : "passed    ");
		std::cout << "brainpoolP512r1 using SHA-384\n";

		fail = !SignatureValidate(signer, verifier);
		pass = pass && !fail;
	}

	// 2.4.1 Examples of ECGDSA over GF(p) with the hash function SHA-512 (p. 38)
	{
		const OID oid = ASN1::brainpoolP512r1();
		DL_GroupParameters_EC<ECP> params(oid);
		Integer x("0x 92006A98 8AF96D91 57AADCF8 62716962 7CE2ECC4 C58ECE5C 1A0A8642 11AB764C 04236FA0 160857A7 8E71CCAE 4D79D52E 5A69A457 8AF50658 1F598FA9 B4F7DA68");
		ECGDSA<ECP, SHA512>::Signer signer(params, x);
		ECGDSA<ECP, SHA512>::Verifier verifier(signer);

		Integer e("0x 1A95EF81 D213BD3B 8191E7FE 7F5BFD43 F51E3EE5 A4FD3D08 4A7C9BB5 411F4649 746AEBC6 623D4DEA 7E02DC5A 85E24AF2 96B5A555 AD470413 71E4BF64 380F3E34");
		Integer k("0x 6942B01D 5901BEC1 506BB874 9618E22E C0FCD7F3 5159D51E D53BA77A 78752128 A58232AD 8E0E021A FDE1477F F4C74FDF FE88AE2D 15D89B56 F6D73C03 77631D2B");

		Integer r, s;
		signer.RawSign(k, e, r, s);

		Integer rExp("0x 0104918B 2B32B1A5 49BD43C3 0092953B 4164CA01 A1A97B5B 0756EA06 3AC16B41 B88A1BAB 4538CD7D 8466180B 3E3F5C86 46AC4A45 F564E9B6 8FEE72ED 00C7AC48");
		Integer sExp("0x 17A011F8 DD7B5665 2B27AA6D 6E7BDF3C 7C23B5FA 32910FBA A107E627 0E1CA8A7 A263F661 8E6098A0 D6CD6BA1 C03544C5 425875EC B3418AF5 A3EE3F32 143E48D2");

		fail = (r != rExp) || (s != sExp);
		pass = pass && !fail;

		const byte msg[] = "Example of ECGDSA with the hash function SHA-512";
		const size_t len = strlen((char*)msg);

		const size_t maxLength = signer.MaxSignatureLength();
		SecByteBlock signature(maxLength);
		r.Encode(signature+          0, maxLength/2);
		s.Encode(signature+maxLength/2, maxLength/2);

		fail = !verifier.VerifyMessage(msg, len, signature, signature.size());
		pass = pass && !fail;

		std::cout << (fail ? "FAILED    " : "passed    ");
		std::cout << "brainpoolP512r1 using SHA-512\n";

		fail = !SignatureValidate(signer, verifier);
		pass = pass && !fail;
	}

	return pass;
}

// from http://www.teletrust.de/fileadmin/files/oid/ecgdsa_final.pdf
// ValidateECGDSA split into standard and thorough due to GH #1134
bool ValidateECGDSAThorough()
{
	bool fail, pass=true;

	// 2.4.1 Examples of ECGDSA over GF(p) with the hash function RIPEMD-160 (p. 10)
	{
		const OID oid = ASN1::brainpoolP192r1();
		DL_GroupParameters_EC<ECP> params(oid);
		Integer x("0x 80F2425E 89B4F585 F27F3536 ED834D68 E3E492DE 08FE84B9");
		ECGDSA<ECP, RIPEMD160>::Signer signer(params, x);
		ECGDSA<ECP, RIPEMD160>::Verifier verifier(signer);

		Integer e("0x 00000000 577EF842 B32FDE45 79727FFF 02F7A280 74ADC4EF");
		Integer k("0x 22C17C2A 367DD85A B8A365ED 06F19C43 F9ED1834 9A9BC044");

		Integer r, s;
		signer.RawSign(k, e, r, s);

		Integer rExp("0x 2D017BE7 F117FF99 4ED6FC63 CA5B4C7A 0430E9FA 095DAFC4");
		Integer sExp("0x C02B5CC5 C51D5411 060BF024 5049F824 839F671D 78A1BBF1");

		fail = (r != rExp) || (s != sExp);
		pass = pass && !fail;

		const byte msg[] = "Example of ECGDSA with the hash function RIPEMD-160";
		const size_t len = strlen((char*)msg);

		const size_t maxLength = signer.MaxSignatureLength();
		SecByteBlock signature(maxLength);
		r.Encode(signature+          0, maxLength/2);
		s.Encode(signature+maxLength/2, maxLength/2);

		fail = !verifier.VerifyMessage(msg, len, signature, signature.size());
		pass = pass && !fail;

		std::cout << (fail ? "FAILED    " : "passed    ");
		std::cout << "brainpoolP192r1 using RIPEMD-160\n";

		fail = !SignatureValidate(signer, verifier);
		pass = pass && !fail;
	}

	// 2.4.1 Examples of ECGDSA over GF(p) with the hash function RIPEMD-160 (p. 13)
	{
		const OID oid = ASN1::brainpoolP256r1();
		DL_GroupParameters_EC<ECP> params(oid);
		Integer x("0x 47B3A278 62DEF037 49ACF0D6 00E69F9B 851D01ED AEFA531F 4D168E78 7307F4D8");
		ECGDSA<ECP, RIPEMD160>::Signer signer(params, x);
		ECGDSA<ECP, RIPEMD160>::Verifier verifier(signer);

		Integer e("0x 00000000 00000000 00000000 577EF842 B32FDE45 79727FFF 02F7A280 74ADC4EF");
		Integer k("0x 908E3099 776261A4 558FF7A9 FA6DFFE0 CA6BB3F9 CB35C2E4 E1DC73FD 5E8C08A3");

		Integer r, s;
		signer.RawSign(k, e, r, s);

		Integer rExp("0x 62CCD1D2 91E62F6A 4FFBD966 C66C85AA BA990BB6 AB0C087D BD54A456 CCC84E4C");
		Integer sExp("0x 9119719B 08EEA0D6 BC56E4D1 D37369BC F3768445 EF65CAE4 A37BF6D4 3BD01646");

		fail = (r != rExp) || (s != sExp);
		pass = pass && !fail;

		const byte msg[] = "Example of ECGDSA with the hash function RIPEMD-160";
		const size_t len = strlen((char*)msg);

		const size_t maxLength = signer.MaxSignatureLength();
		SecByteBlock signature(maxLength);
		r.Encode(signature+          0, maxLength/2);
		s.Encode(signature+maxLength/2, maxLength/2);

		fail = !verifier.VerifyMessage(msg, len, signature, signature.size());
		pass = pass && !fail;

		std::cout << (fail ? "FAILED    " : "passed    ");
		std::cout << "brainpoolP256r1 using RIPEMD-160\n";

		fail = !SignatureValidate(signer, verifier);
		pass = pass && !fail;
	}

	// 2.4.1 Examples of ECGDSA over GF(p) with the hash function RIPEMD-160 (p. 16)
	{
		const OID oid = ASN1::brainpoolP320r1();
		DL_GroupParameters_EC<ECP> params(oid);
		Integer x("0x 48683594 5A3A284F FC52629A D48D8F37 F4B2E993 9C52BC72 362A9961 40192AEF 7D2AAFF0 C73A51C5");
		ECGDSA<ECP, RIPEMD160>::Signer signer(params, x);
		ECGDSA<ECP, RIPEMD160>::Verifier verifier(signer);

		Integer e("0x 00000000 00000000 00000000 00000000 00000000 577EF842 B32FDE45 79727FFF 02F7A280 74ADC4EF");
		Integer k("0x C70BC00A 77AD7872 5D36CEEC 27D6F956 FB546EEF 6DC90E35 31452BD8 7ECE8A4A 7AD730AD C299D81B");

		Integer r, s;
		signer.RawSign(k, e, r, s);

		Integer rExp("0x 3C925969 FAB22F7A E7B8CC5D 50CB0867 DFDB2CF4 FADA3D49 0DF75D72 F7563186 419494C9 8F9C82A6");
		Integer sExp("0x 06AB5250 B31A8E93 56194894 61733200 E4FD5C12 75C0AB37 E7E41149 5BAAE145 41DF6DE6 66B8CA56");

		fail = (r != rExp) || (s != sExp);
		pass = pass && !fail;

		const byte msg[] = "Example of ECGDSA with the hash function RIPEMD-160";
		const size_t len = strlen((char*)msg);

		const size_t maxLength = signer.MaxSignatureLength();
		SecByteBlock signature(maxLength);
		r.Encode(signature+          0, maxLength/2);
		s.Encode(signature+maxLength/2, maxLength/2);

		fail = !verifier.VerifyMessage(msg, len, signature, signature.size());
		pass = pass && !fail;

		std::cout << (fail ? "FAILED    " : "passed    ");
		std::cout << "brainpoolP320r1 using RIPEMD-160\n";

		fail = !SignatureValidate(signer, verifier);
		pass = pass && !fail;
	}

	return pass;
}

// ValidateECGDSA split into standard and thorough due to GH #1134
bool ValidateECGDSA(bool thorough)
{
	std::cout << "\nECGDSA validation suite running...\n\n";

	bool pass = true, fail;

	fail = !ValidateECGDSAStandard();
	pass = pass && !fail;

	if (thorough) {
		fail = !ValidateECGDSAThorough();
		pass = pass && !fail;
	}

	return pass;
}

bool ValidateESIGN()
{
	std::cout << "\nESIGN validation suite running...\n\n";

	bool pass = true, fail;

	const char plain[] = "test";
	const byte signature[] =
		"\xA3\xE3\x20\x65\xDE\xDA\xE7\xEC\x05\xC1\xBF\xCD\x25\x79\x7D\x99\xCD\xD5\x73\x9D\x9D\xF3\xA4\xAA\x9A\xA4\x5A\xC8\x23\x3D\x0D\x37"
		"\xFE\xBC\x76\x3F\xF1\x84\xF6\x59\x14\x91\x4F\x0C\x34\x1B\xAE\x9A\x5C\x2E\x2E\x38\x08\x78\x77\xCB\xDC\x3C\x7E\xA0\x34\x44\x5B\x0F"
		"\x67\xD9\x35\x2A\x79\x47\x1A\x52\x37\x71\xDB\x12\x67\xC1\xB6\xC6\x66\x73\xB3\x40\x2E\xD6\xF2\x1A\x84\x0A\xB6\x7B\x0F\xEB\x8B\x88"
		"\xAB\x33\xDD\xE4\x83\x21\x90\x63\x2D\x51\x2A\xB1\x6F\xAB\xA7\x5C\xFD\x77\x99\xF2\xE1\xEF\x67\x1A\x74\x02\x37\x0E\xED\x0A\x06\xAD"
		"\xF4\x15\x65\xB8\xE1\xD1\x45\xAE\x39\x19\xB4\xFF\x5D\xF1\x45\x7B\xE0\xFE\x72\xED\x11\x92\x8F\x61\x41\x4F\x02\x00\xF2\x76\x6F\x7C"
		"\x79\xA2\xE5\x52\x20\x5D\x97\x5E\xFE\x39\xAE\x21\x10\xFB\x35\xF4\x80\x81\x41\x13\xDD\xE8\x5F\xCA\x1E\x4F\xF8\x9B\xB2\x68\xFB\x28";

	FileSource keys(DataDir("TestData/esig1536.dat").c_str(), true, new HexDecoder);
	ESIGN<SHA1>::Signer signer(keys);
	ESIGN<SHA1>::Verifier verifier(signer);

	fail = !SignatureValidate(signer, verifier);
	pass = pass && !fail;

	fail = !verifier.VerifyMessage((byte *)plain, strlen(plain), signature, verifier.SignatureLength());
	pass = pass && !fail;

	std::cout << (fail ? "FAILED    " : "passed    ");
	std::cout << "verification check against test vector\n";

	pass = TestSignatureBounds("ESIGN", signer, verifier) && pass;

	std::cout << "Generating signature key from seed..." << std::endl;
	signer.AccessKey().GenerateRandom(GlobalRNG(), MakeParameters("Seed", ConstByteArrayParameter((const byte *)"test", 4))("KeySize", 3*512));
	verifier = signer;

	fail = !SignatureValidate(signer, verifier);
	pass = pass && !fail;

	return pass;
}

bool ValidateEd25519()
{
	std::cout << "\ned25519 validation suite running...\n\n";
	bool pass = true, fail;

	const char plain[] = "test";
	const byte signature[] =
		"\x91\x12\x44\x91\xA5\x99\xF8\x49\xBA\xB2\xC4\xF2\xBA\x0B\xAA\x99"
		"\xC8\xC5\xF5\x19\xDC\x07\xD4\x4C\xF7\x31\xDE\x2F\x2B\x81\xB2\x81"
		"\xF6\xA7\xDE\x33\x29\xCA\x45\xAC\x69\x2A\x80\xB7\xDB\x7F\x07\x37"
		"\x77\xC4\xBF\xC5\x45\x79\x3A\xAC\xB5\x16\xAE\x4E\xD9\x16\x95\x0E";

	FileSource keys(DataDir("TestData/ed25519.dat").c_str(), true, new HexDecoder);
	ed25519::Signer signer(keys);
	ed25519::Verifier verifier(signer);

	fail = !SignatureValidate(signer, verifier);
	pass = pass && !fail;

	fail = !verifier.VerifyMessage((byte *)plain, strlen(plain), signature, verifier.SignatureLength());
	pass = pass && !fail;

	std::cout << (fail ? "FAILED    " : "passed    ");
	std::cout << "verification check against test vector\n";

	// Non-canonical public-key rejection (RFC 8032).
	try {
		// canonical y
		const byte pk_id[32] = { 0x01 };
		const byte pk_pminus1[32] = {
			0xec,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
			0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0x7f };
		// non-canonical y: p, p+1, 2^255-1
		const byte pk_p[32] = {
			0xed,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
			0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0x7f };
		const byte pk_pplus1[32] = {
			0xee,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
			0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0x7f };
		const byte pk_top[32] = {
			0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
			0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0x7f };

		ed25519PublicKey k_id; k_id.SetPublicElement(pk_id);
		ed25519PublicKey k_pminus1; k_pminus1.SetPublicElement(pk_pminus1);
		ed25519PublicKey k_p; k_p.SetPublicElement(pk_p);
		ed25519PublicKey k_pplus1; k_pplus1.SetPublicElement(pk_pplus1);
		ed25519PublicKey k_top; k_top.SetPublicElement(pk_top);

		// Level 1 exercises canonicality only; level 2+ adds small-order
		// rejection which would also catch the canonical baselines below.
		const bool v_id = k_id.Validate(NullRNG(), 1);
		const bool v_pminus1 = k_pminus1.Validate(NullRNG(), 1);
		const bool v_p = k_p.Validate(NullRNG(), 1);
		const bool v_pplus1 = k_pplus1.Validate(NullRNG(), 1);
		const bool v_top = k_top.Validate(NullRNG(), 1);

		// R = identity, S = 0 is the forgery for the identity key and its aliases.
		// The verifier's small-order check stops y = p and p + 1 before Donna;
		// y = 2^255 - 1 reaches Donna's canonical check.
		byte sig[64] = { 0 };
		sig[0] = 0x01;
		const byte msg[] = { 't','e','s','t' };

		ed25519Verifier ver_p(pk_p);
		ed25519Verifier ver_pplus1(pk_pplus1);
		ed25519Verifier ver_top(pk_top);

		const bool s_p = ver_p.VerifyMessage(msg, sizeof(msg), sig, sizeof(sig));
		const bool s_pplus1 = ver_pplus1.VerifyMessage(msg, sizeof(msg), sig, sizeof(sig));
		const bool s_top = ver_top.VerifyMessage(msg, sizeof(msg), sig, sizeof(sig));

		fail = !(v_id && v_pminus1 && !v_p && !v_pplus1 && !v_top &&
		         !s_p && !s_pplus1 && !s_top);
	}
	catch (const Exception&) {
		fail = true;
	}

	pass = pass && !fail;

	std::cout << (fail ? "FAILED    " : "passed    ");
	std::cout << "non-canonical public-key rejection\n";

	// Small-order public-key rejection at level 2. The rows are y = 0, 1, the
	// two of order 8 and p-1, then p and p+1, each tried with either sign bit.
	try {
		const byte smallOrder[7][32] = {
			{ 0x00 },
			{ 0x01 },
			{ 0x26,0xe8,0x95,0x8f,0xc2,0xb2,0x27,0xb0,0x45,0xc3,0xf4,0x89,0xf2,0xef,0x98,0xf0,
			  0xd5,0xdf,0xac,0x05,0xd3,0xc6,0x33,0x39,0xb1,0x38,0x02,0x88,0x6d,0x53,0xfc,0x05 },
			{ 0xc7,0x17,0x6a,0x70,0x3d,0x4d,0xd8,0x4f,0xba,0x3c,0x0b,0x76,0x0d,0x10,0x67,0x0f,
			  0x2a,0x20,0x53,0xfa,0x2c,0x39,0xcc,0xc6,0x4e,0xc7,0xfd,0x77,0x92,0xac,0x03,0x7a },
			{ 0xec,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
			  0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0x7f },
			{ 0xed,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
			  0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0x7f },
			{ 0xee,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
			  0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0x7f }
		};

		// R = identity, S = 0 verifies under a key of order n for one message in n.
		byte forged[64] = { 0 };
		forged[0] = 0x01;

		bool rejected = true;
		for (size_t i = 0; i < 7; i++) {
			for (int sign = 0; sign < 2; sign++) {
				byte y[32];
				for (size_t j = 0; j < 32; j++)
					y[j] = smallOrder[i][j];
				if (sign) y[31] |= 0x80;
				ed25519PublicKey key; key.SetPublicElement(y);
				rejected = !key.Validate(NullRNG(), 2) && rejected;
				rejected = ed25519PrivateKey().IsSmallOrder(y) && rejected;

				ed25519Verifier verifier(y);
				for (unsigned int m = 0; m < 64; m++) {
					const byte msg[1] = { (byte)m };
					rejected = !verifier.VerifyMessage(msg, 1, forged, 64) && rejected;
					std::istringstream stream(std::string(1, (char)m));
					rejected = !verifier.VerifyStream(stream, forged, 64) && rejected;
				}
			}
		}

		// The private key checks its public key at level 1.
		const byte sk[32] = { 0 };
		ed25519PrivateKey priv;
		priv.AssignFrom(MakeParameters
			(Name::PrivateExponent(), ConstByteArrayParameter(sk, 32))
			(Name::PublicElement(), ConstByteArrayParameter(smallOrder[2], 32)));
		rejected = !priv.Validate(NullRNG(), 1) && rejected;

		ed25519Signer freshSigner(GlobalRNG());
		ed25519Verifier fresh(freshSigner);
		bool freshOk = fresh.GetPublicKey().Validate(NullRNG(), 2);
		freshOk = freshSigner.GetPrivateKey().Validate(NullRNG(), 1) && freshOk;

		// A rejected call leaves the accumulator empty for the next message.
		const byte msg[] = { 't','e','s','t' };
		byte sig[64];
		freshSigner.SignMessage(GlobalRNG(), msg, sizeof(msg), sig);

		ed25519Verifier small(smallOrder[1]);
		member_ptr<PK_MessageAccumulator> acc(small.NewVerificationAccumulator());
		small.InputSignature(*acc, forged, 64);
		acc->Update(msg, sizeof(msg));
		rejected = !small.VerifyAndRestart(*acc) && rejected;
		fresh.InputSignature(*acc, sig, 64);
		acc->Update(msg, sizeof(msg));
		freshOk = fresh.VerifyAndRestart(*acc) && freshOk;

		fail = !(rejected && freshOk);
	}
	catch (const Exception&) {
		fail = true;
	}

	pass = pass && !fail;

	std::cout << (fail ? "FAILED    " : "passed    ");
	std::cout << "small-order public-key rejection\n";

	// A signature is exactly 64 bytes (RFC 8032).
	try {
		// RFC 8032 test 1 key. This signature ends in a zero byte.
		const byte pk[32] = {
			0xd7,0x5a,0x98,0x01,0x82,0xb1,0x0a,0xb7,0xd5,0x4b,0xfe,0xd3,0xc9,0x64,0x07,0x3a,
			0x0e,0xe1,0x72,0xf3,0xda,0xa6,0x23,0x25,0xaf,0x02,0x1a,0x68,0xf7,0x07,0x51,0x1a };
		const byte msg[1] = { 0x16 };
		const byte sig[64] = {
			0x9c,0x13,0x1e,0xa1,0x4e,0x59,0x40,0x71,0x6c,0x95,0x7c,0x5d,0x4a,0x4b,0x47,0x79,
			0xd4,0xe2,0xa4,0x22,0x4f,0x42,0x56,0xfe,0xcb,0xe4,0xfa,0x4d,0xe2,0x92,0xc7,0x32,
			0x53,0x52,0xff,0xb0,0x8a,0x95,0x15,0x12,0x15,0x11,0xad,0xcb,0xf4,0x35,0x3f,0x41,
			0x49,0xde,0xd0,0x61,0x09,0x2d,0xfe,0x25,0x03,0xce,0x33,0xed,0x9e,0x27,0xeb,0x00 };
		const std::string text(1, (char)msg[0]);
		ed25519Verifier ver(pk);

		std::istringstream good(text);
		bool accepted = ver.VerifyMessage(msg, 1, sig, 64);
		accepted = ver.VerifyStream(good, sig, 64) && accepted;

		// Each buffer is allocated at its stated length.
		bool rejected = true;
		const size_t lengths[] = { 1, 32, 63, 65 };
		for (size_t i = 0; i < COUNTOF(lengths); ++i) {
			std::vector<byte> buf(lengths[i], 0);
			std::memcpy(&buf[0], sig, STDMIN(lengths[i], sizeof(sig)));
			std::istringstream stream(text);
			rejected = !ver.VerifyMessage(msg, 1, &buf[0], buf.size()) && rejected;
			rejected = !ver.VerifyStream(stream, &buf[0], buf.size()) && rejected;
		}
		std::istringstream empty(text);
		rejected = !ver.VerifyMessage(msg, 1, sig, 0) && rejected;
		rejected = !ver.VerifyStream(empty, sig, 0) && rejected;
		rejected = !ver.VerifyMessage(msg, 1, NULLPTR, 64) && rejected;

		// An accumulator verifies only the signature supplied for that pass.
		member_ptr<PK_MessageAccumulator> acc(ver.NewVerificationAccumulator());
		acc->Update(msg, 1);
		rejected = !ver.VerifyAndRestart(*acc) && rejected;

		ver.InputSignature(*acc, sig, 64);
		ver.InputSignature(*acc, sig, 32);
		acc->Update(msg, 1);
		rejected = !ver.VerifyAndRestart(*acc) && rejected;

		ver.InputSignature(*acc, sig, 64);
		acc->Update(msg, 1);
		accepted = ver.VerifyAndRestart(*acc) && accepted;
		acc->Update(msg, 1);
		rejected = !ver.VerifyAndRestart(*acc) && rejected;

		ver.InputSignature(*acc, sig, 64);
		acc->Update(msg, 1);
		accepted = ver.VerifyAndRestart(*acc) && accepted;

		std::istringstream null(text);
		rejected = !ver.VerifyStream(null, NULLPTR, 64) && rejected;

		fail = !(accepted && rejected);
	}
	catch (const Exception&) {
		fail = true;
	}

	pass = pass && !fail;

	std::cout << (fail ? "FAILED    " : "passed    ");
	std::cout << "signature length\n";

	return pass;
}

NAMESPACE_END  // Test
NAMESPACE_END  // CryptoPP
