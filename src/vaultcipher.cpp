#include "vaultcipher.h"

#include <sodium.h>

#include <algorithm>
#include <array>
#include <stdexcept>

namespace omasecrets {
namespace {

constexpr std::array<char, 4> kMagic{'O', 'M', 'S', 'V'};
constexpr quint16 kVersion = 1;
constexpr quint32 kOpsLimit = crypto_pwhash_OPSLIMIT_INTERACTIVE;
constexpr quint64 kMemLimit = crypto_pwhash_MEMLIMIT_INTERACTIVE;
constexpr quint32 kMinOpsLimit = 1;
constexpr quint32 kMaxOpsLimit = 4;
constexpr quint64 kMinMemLimit = 8ULL * 1024 * 1024;
constexpr quint64 kMaxMemLimit = 128ULL * 1024 * 1024;
constexpr qsizetype kHeaderSize = 4 + 2 + 4 + 8 + crypto_pwhash_SALTBYTES +
                                  crypto_aead_xchacha20poly1305_ietf_NPUBBYTES + 4;
constexpr qsizetype kMaxPlaintextSize = 64 * 1024 * 1024;

bool initializeSodium() {
  static const bool initialized = sodium_init() >= 0;
  return initialized;
}

void appendU16(QByteArray& out, quint16 value) {
  out.append(static_cast<char>((value >> 8) & 0xff));
  out.append(static_cast<char>(value & 0xff));
}

void appendU32(QByteArray& out, quint32 value) {
  for (int shift = 24; shift >= 0; shift -= 8) {
    out.append(static_cast<char>((value >> shift) & 0xff));
  }
}

void appendU64(QByteArray& out, quint64 value) {
  for (int shift = 56; shift >= 0; shift -= 8) {
    out.append(static_cast<char>((value >> shift) & 0xff));
  }
}

quint16 readU16(QByteArrayView bytes, qsizetype offset) {
  return (static_cast<quint16>(static_cast<quint8>(bytes[offset])) << 8) |
         static_cast<quint8>(bytes[offset + 1]);
}

quint32 readU32(QByteArrayView bytes, qsizetype offset) {
  quint32 value = 0;
  for (qsizetype i = 0; i < 4; ++i) {
    value = (value << 8) | static_cast<quint8>(bytes[offset + i]);
  }
  return value;
}

quint64 readU64(QByteArrayView bytes, qsizetype offset) {
  quint64 value = 0;
  for (qsizetype i = 0; i < 8; ++i) {
    value = (value << 8) | static_cast<quint8>(bytes[offset + i]);
  }
  return value;
}

class Key final {
 public:
  Key() = default;
  Key(const Key&) = delete;
  Key& operator=(const Key&) = delete;
  Key(Key&& other) noexcept : bytes(other.bytes) {
    sodium_memzero(other.bytes.data(), other.bytes.size());
  }
  Key& operator=(Key&& other) noexcept {
    if (this == &other) return *this;
    sodium_memzero(bytes.data(), bytes.size());
    bytes = other.bytes;
    sodium_memzero(other.bytes.data(), other.bytes.size());
    return *this;
  }
  ~Key() { sodium_memzero(bytes.data(), bytes.size()); }
  std::array<unsigned char, crypto_aead_xchacha20poly1305_ietf_KEYBYTES> bytes{};
};

Key deriveKey(QByteArrayView password, QByteArrayView salt, quint32 opsLimit,
              quint64 memLimit) {
  Key key;
  if (crypto_pwhash(key.bytes.data(), key.bytes.size(), password.data(),
                    static_cast<unsigned long long>(password.size()),
                    reinterpret_cast<const unsigned char*>(salt.data()),
                    opsLimit, static_cast<size_t>(memLimit),
                    crypto_pwhash_ALG_ARGON2ID13) != 0) {
    throw std::runtime_error("insufficient memory for vault key derivation");
  }
  return key;
}

}  // namespace

QByteArray VaultCipher::seal(QByteArrayView password, QByteArrayView plaintext) {
  if (!initializeSodium()) {
    throw std::runtime_error("libsodium initialization failed");
  }
  if (password.isEmpty()) {
    throw std::invalid_argument("vault password must not be empty");
  }
  if (plaintext.size() > kMaxPlaintextSize) {
    throw std::length_error("vault plaintext exceeds the 64 MiB limit");
  }

  std::array<unsigned char, crypto_pwhash_SALTBYTES> salt{};
  std::array<unsigned char, crypto_aead_xchacha20poly1305_ietf_NPUBBYTES> nonce{};
  randombytes_buf(salt.data(), salt.size());
  randombytes_buf(nonce.data(), nonce.size());

  const auto cipherLength = plaintext.size() + crypto_aead_xchacha20poly1305_ietf_ABYTES;
  QByteArray header;
  header.reserve(kHeaderSize);
  header.append(kMagic.data(), static_cast<qsizetype>(kMagic.size()));
  appendU16(header, kVersion);
  appendU32(header, kOpsLimit);
  appendU64(header, kMemLimit);
  header.append(reinterpret_cast<const char*>(salt.data()), salt.size());
  header.append(reinterpret_cast<const char*>(nonce.data()), nonce.size());
  appendU32(header, static_cast<quint32>(cipherLength));

  Key key = deriveKey(password, QByteArrayView(
      reinterpret_cast<const char*>(salt.data()), salt.size()), kOpsLimit, kMemLimit);
  QByteArray encrypted(cipherLength, Qt::Uninitialized);
  unsigned long long encryptedLength = 0;
  if (crypto_aead_xchacha20poly1305_ietf_encrypt(
          reinterpret_cast<unsigned char*>(encrypted.data()), &encryptedLength,
          reinterpret_cast<const unsigned char*>(plaintext.data()),
          static_cast<unsigned long long>(plaintext.size()),
          reinterpret_cast<const unsigned char*>(header.constData()),
          static_cast<unsigned long long>(header.size()), nullptr, nonce.data(),
          key.bytes.data()) != 0) {
    sodium_memzero(encrypted.data(), static_cast<size_t>(encrypted.size()));
    throw std::runtime_error("vault encryption failed");
  }
  encrypted.resize(static_cast<qsizetype>(encryptedLength));
  header.append(encrypted);
  return header;
}

std::optional<SecureBytes> VaultCipher::open(QByteArrayView password,
                                             QByteArrayView ciphertext) {
  if (!initializeSodium()) {
    throw std::runtime_error("libsodium initialization failed");
  }
  if (ciphertext.size() < kHeaderSize + crypto_aead_xchacha20poly1305_ietf_ABYTES ||
      ciphertext.size() > kHeaderSize + kMaxPlaintextSize +
                              crypto_aead_xchacha20poly1305_ietf_ABYTES) {
    throw std::invalid_argument("vault ciphertext has an invalid size");
  }
  if (!std::equal(kMagic.cbegin(), kMagic.cend(), ciphertext.cbegin())) {
    throw std::invalid_argument("vault ciphertext has an invalid signature");
  }
  if (readU16(ciphertext, 4) != kVersion) {
    throw std::invalid_argument("unsupported vault format version");
  }

  const quint32 opsLimit = readU32(ciphertext, 6);
  const quint64 memLimit = readU64(ciphertext, 10);
  if (opsLimit < kMinOpsLimit || opsLimit > kMaxOpsLimit ||
      memLimit < kMinMemLimit || memLimit > kMaxMemLimit) {
    throw std::invalid_argument("vault KDF parameters are outside supported limits");
  }

  const qsizetype saltOffset = 18;
  const qsizetype nonceOffset = saltOffset + crypto_pwhash_SALTBYTES;
  const qsizetype lengthOffset = nonceOffset + crypto_aead_xchacha20poly1305_ietf_NPUBBYTES;
  const quint32 storedCipherLength = readU32(ciphertext, lengthOffset);
  if (storedCipherLength != static_cast<quint32>(ciphertext.size() - kHeaderSize)) {
    throw std::invalid_argument("vault ciphertext length does not match its header");
  }
  if (password.isEmpty()) return std::nullopt;

  const QByteArrayView salt(ciphertext.data() + saltOffset, crypto_pwhash_SALTBYTES);
  const QByteArrayView nonce(ciphertext.data() + nonceOffset,
                             crypto_aead_xchacha20poly1305_ietf_NPUBBYTES);
  Key key = deriveKey(password, salt, opsLimit, memLimit);
  const qsizetype plaintextLength =
      ciphertext.size() - kHeaderSize - crypto_aead_xchacha20poly1305_ietf_ABYTES;
  SecureBytes plaintext(plaintextLength);
  unsigned long long actualLength = 0;
  if (crypto_aead_xchacha20poly1305_ietf_decrypt(
          reinterpret_cast<unsigned char*>(plaintext.data()), &actualLength, nullptr,
          reinterpret_cast<const unsigned char*>(ciphertext.data() + kHeaderSize),
          static_cast<unsigned long long>(storedCipherLength),
          reinterpret_cast<const unsigned char*>(ciphertext.data()),
          static_cast<unsigned long long>(kHeaderSize),
          reinterpret_cast<const unsigned char*>(nonce.data()), key.bytes.data()) != 0) {
    plaintext.clear();
    return std::nullopt;
  }
  if (actualLength != static_cast<unsigned long long>(plaintextLength)) {
    plaintext.clear();
    throw std::runtime_error("vault decryption returned an invalid plaintext size");
  }
  return plaintext;
}

}  // namespace omasecrets
