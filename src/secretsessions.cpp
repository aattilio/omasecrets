#include "secretsessions.h"

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/param_build.h>
#include <openssl/params.h>
#include <openssl/rand.h>

#include <sodium.h>

#include <QUuid>

#include <algorithm>
#include <memory>
#include <stdexcept>
#include <utility>

namespace omasecrets {
namespace {

constexpr char kPlainAlgorithm[] = "plain";
constexpr char kDhAlgorithm[] = "dh-ietf1024-sha256-aes128-cbc-pkcs7";
constexpr qsizetype kMaxSecretBytes = 32 * 1024 * 1024;
constexpr qsizetype kDhPublicKeyBytes = 128;
constexpr qsizetype kAesKeyBytes = 16;
constexpr qsizetype kIvBytes = 16;

constexpr char kOakleyGroup2Prime[] =
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381"
    "FFFFFFFFFFFFFFFF";

template <typename T, void (*Free)(T*)>
using OpenSslPtr = std::unique_ptr<T, decltype(Free)>;

using BnPtr = OpenSslPtr<BIGNUM, BN_clear_free>;
using ParamBuilderPtr = OpenSslPtr<OSSL_PARAM_BLD, OSSL_PARAM_BLD_free>;
using ParamsPtr = OpenSslPtr<OSSL_PARAM, OSSL_PARAM_free>;
using PkeyPtr = OpenSslPtr<EVP_PKEY, EVP_PKEY_free>;
using PkeyContextPtr = OpenSslPtr<EVP_PKEY_CTX, EVP_PKEY_CTX_free>;

[[noreturn]] void cryptoError(const char* operation) {
  throw std::runtime_error(operation);
}

QByteArray publicKeyBytes(EVP_PKEY* key) {
  BIGNUM* rawPublic = nullptr;
  if (EVP_PKEY_get_bn_param(key, OSSL_PKEY_PARAM_PUB_KEY, &rawPublic) != 1) {
    cryptoError("cannot read the generated DH public key");
  }
  BnPtr publicKey(rawPublic, BN_clear_free);
  QByteArray encoded(kDhPublicKeyBytes, Qt::Uninitialized);
  const int written = BN_bn2binpad(publicKey.get(),
                                   reinterpret_cast<unsigned char*>(encoded.data()),
                                   static_cast<int>(encoded.size()));
  if (written != encoded.size()) {
    sodium_memzero(encoded.data(), static_cast<size_t>(encoded.size()));
    cryptoError("cannot encode the generated DH public key");
  }
  while (encoded.size() > 1 && encoded.front() == '\0') encoded.remove(0, 1);
  return encoded;
}

std::pair<QByteArray, QByteArray> deriveSessionKey(
    const QByteArray& clientPublicKey) {
  BIGNUM* rawPrime = nullptr;
  if (BN_hex2bn(&rawPrime, kOakleyGroup2Prime) == 0) {
    cryptoError("cannot load the Secret Service DH group");
  }
  BnPtr prime(rawPrime, BN_clear_free);
  BnPtr generator(BN_new(), BN_clear_free);
  BnPtr peerPublic(BN_bin2bn(
      reinterpret_cast<const unsigned char*>(clientPublicKey.constData()),
      static_cast<int>(clientPublicKey.size()), nullptr), BN_clear_free);
  BnPtr upperBound(BN_dup(prime.get()), BN_clear_free);
  BnPtr subgroupOrder(BN_dup(prime.get()), BN_clear_free);
  BnPtr subgroupCheck(BN_new(), BN_clear_free);
  OpenSslPtr<BN_CTX, BN_CTX_free> bnContext(BN_CTX_new(), BN_CTX_free);
  if (!generator || !peerPublic || !upperBound || !subgroupOrder ||
      !subgroupCheck || !bnContext || BN_set_word(generator.get(), 2) != 1 ||
      BN_sub_word(upperBound.get(), 2) != 1 ||
      BN_sub_word(subgroupOrder.get(), 1) != 1 ||
      BN_rshift1(subgroupOrder.get(), subgroupOrder.get()) != 1) {
    cryptoError("cannot prepare the Secret Service DH group");
  }
  if (clientPublicKey.isEmpty() || clientPublicKey.size() > kDhPublicKeyBytes ||
      BN_cmp(peerPublic.get(), BN_value_one()) <= 0 ||
      BN_cmp(peerPublic.get(), upperBound.get()) > 0 ||
      BN_mod_exp(subgroupCheck.get(), peerPublic.get(), subgroupOrder.get(),
                 prime.get(), bnContext.get()) != 1 ||
      !BN_is_one(subgroupCheck.get())) {
    throw std::invalid_argument("invalid Secret Service DH public key");
  }

  ParamBuilderPtr parameterBuilder(OSSL_PARAM_BLD_new(), OSSL_PARAM_BLD_free);
  if (!parameterBuilder ||
      OSSL_PARAM_BLD_push_BN(parameterBuilder.get(), OSSL_PKEY_PARAM_FFC_P,
                             prime.get()) != 1 ||
      OSSL_PARAM_BLD_push_BN(parameterBuilder.get(), OSSL_PKEY_PARAM_FFC_G,
                             generator.get()) != 1) {
    cryptoError("cannot build the Secret Service DH parameters");
  }
  ParamsPtr dhParameters(OSSL_PARAM_BLD_to_param(parameterBuilder.get()),
                         OSSL_PARAM_free);
  PkeyContextPtr parameterContext(EVP_PKEY_CTX_new_from_name(nullptr, "DH", nullptr),
                                  EVP_PKEY_CTX_free);
  EVP_PKEY* rawParameters = nullptr;
  if (!dhParameters || !parameterContext ||
      EVP_PKEY_fromdata_init(parameterContext.get()) <= 0 ||
      EVP_PKEY_fromdata(parameterContext.get(), &rawParameters,
                        EVP_PKEY_KEY_PARAMETERS, dhParameters.get()) <= 0) {
    cryptoError("cannot initialize the Secret Service DH parameters");
  }
  PkeyPtr parameters(rawParameters, EVP_PKEY_free);
  PkeyContextPtr keyContext(EVP_PKEY_CTX_new(parameters.get(), nullptr),
                            EVP_PKEY_CTX_free);
  EVP_PKEY* rawPrivateKey = nullptr;
  if (!keyContext || EVP_PKEY_keygen_init(keyContext.get()) <= 0 ||
      EVP_PKEY_generate(keyContext.get(), &rawPrivateKey) <= 0) {
    cryptoError("cannot generate the Secret Service DH key");
  }
  PkeyPtr privateKey(rawPrivateKey, EVP_PKEY_free);
  QByteArray serverPublicKey = publicKeyBytes(privateKey.get());

  ParamBuilderPtr peerBuilder(OSSL_PARAM_BLD_new(), OSSL_PARAM_BLD_free);
  if (!peerBuilder ||
      OSSL_PARAM_BLD_push_BN(peerBuilder.get(), OSSL_PKEY_PARAM_FFC_P,
                             prime.get()) != 1 ||
      OSSL_PARAM_BLD_push_BN(peerBuilder.get(), OSSL_PKEY_PARAM_FFC_G,
                             generator.get()) != 1 ||
      OSSL_PARAM_BLD_push_BN(peerBuilder.get(), OSSL_PKEY_PARAM_PUB_KEY,
                             peerPublic.get()) != 1) {
    cryptoError("cannot build the Secret Service peer key");
  }
  ParamsPtr peerParameters(OSSL_PARAM_BLD_to_param(peerBuilder.get()),
                           OSSL_PARAM_free);
  PkeyContextPtr peerContext(EVP_PKEY_CTX_new_from_name(nullptr, "DH", nullptr),
                             EVP_PKEY_CTX_free);
  EVP_PKEY* rawPeerKey = nullptr;
  if (!peerParameters || !peerContext ||
      EVP_PKEY_fromdata_init(peerContext.get()) <= 0 ||
      EVP_PKEY_fromdata(peerContext.get(), &rawPeerKey, EVP_PKEY_PUBLIC_KEY,
                        peerParameters.get()) <= 0) {
    cryptoError("cannot import the Secret Service peer key");
  }
  PkeyPtr peerKey(rawPeerKey, EVP_PKEY_free);
  PkeyContextPtr deriveContext(EVP_PKEY_CTX_new(privateKey.get(), nullptr),
                               EVP_PKEY_CTX_free);
  size_t sharedSize = 0;
  if (!deriveContext || EVP_PKEY_derive_init(deriveContext.get()) <= 0 ||
      EVP_PKEY_derive_set_peer(deriveContext.get(), peerKey.get()) <= 0 ||
      EVP_PKEY_derive(deriveContext.get(), nullptr, &sharedSize) <= 0 ||
      sharedSize == 0 || sharedSize > static_cast<size_t>(kDhPublicKeyBytes)) {
    cryptoError("cannot derive the Secret Service shared key");
  }
  QByteArray shared(static_cast<qsizetype>(sharedSize), Qt::Uninitialized);
  if (EVP_PKEY_derive(
          deriveContext.get(), reinterpret_cast<unsigned char*>(shared.data()),
          &sharedSize) <= 0) {
    sodium_memzero(shared.data(), static_cast<size_t>(shared.size()));
    cryptoError("cannot derive the Secret Service shared key");
  }
  if (shared.size() < kDhPublicKeyBytes) {
    QByteArray padded(kDhPublicKeyBytes, '\0');
    std::copy(shared.cbegin(), shared.cend(),
              padded.end() - shared.size());
    sodium_memzero(shared.data(), static_cast<size_t>(shared.size()));
    shared = std::move(padded);
  }

  PkeyContextPtr kdfContext(EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, nullptr),
                            EVP_PKEY_CTX_free);
  QByteArray key(kAesKeyBytes, Qt::Uninitialized);
  const unsigned char empty = 0;
  size_t keySize = static_cast<size_t>(key.size());
  const bool derived = kdfContext &&
      EVP_PKEY_derive_init(kdfContext.get()) > 0 &&
      EVP_PKEY_CTX_set_hkdf_md(kdfContext.get(), EVP_sha256()) > 0 &&
      EVP_PKEY_CTX_set1_hkdf_salt(kdfContext.get(), &empty, 0) > 0 &&
      EVP_PKEY_CTX_set1_hkdf_key(
          kdfContext.get(), reinterpret_cast<const unsigned char*>(shared.constData()),
          static_cast<int>(shared.size())) > 0 &&
      EVP_PKEY_CTX_add1_hkdf_info(kdfContext.get(), &empty, 0) > 0 &&
      EVP_PKEY_derive(kdfContext.get(), reinterpret_cast<unsigned char*>(key.data()),
                      &keySize) > 0 &&
      keySize == static_cast<size_t>(key.size());
  sodium_memzero(shared.data(), static_cast<size_t>(shared.size()));
  if (!derived) {
    sodium_memzero(key.data(), static_cast<size_t>(key.size()));
    cryptoError("cannot derive the Secret Service AES key");
  }
  return {std::move(key), std::move(serverPublicKey)};
}

QByteArray crypt(const QByteArray& key, const QByteArray& input,
                 const QByteArray& iv, bool encrypt) {
  if (key.size() != kAesKeyBytes || iv.size() != kIvBytes ||
      input.size() > kMaxSecretBytes + EVP_MAX_BLOCK_LENGTH) {
    throw std::invalid_argument("invalid Secret Service encrypted payload");
  }
  OpenSslPtr<EVP_CIPHER_CTX, EVP_CIPHER_CTX_free> context(EVP_CIPHER_CTX_new(),
                                                         EVP_CIPHER_CTX_free);
  QByteArray output(input.size() + EVP_MAX_BLOCK_LENGTH, Qt::Uninitialized);
  const auto* keyBytes = reinterpret_cast<const unsigned char*>(key.constData());
  const auto* ivBytes = reinterpret_cast<const unsigned char*>(iv.constData());
  const auto* inputBytes = reinterpret_cast<const unsigned char*>(input.constData());
  auto* outputBytes = reinterpret_cast<unsigned char*>(output.data());
  int firstSize = 0;
  int finalSize = 0;
  const bool initialized = context &&
      (encrypt ? EVP_EncryptInit_ex(context.get(), EVP_aes_128_cbc(), nullptr,
                                    keyBytes, ivBytes)
               : EVP_DecryptInit_ex(context.get(), EVP_aes_128_cbc(), nullptr,
                                    keyBytes, ivBytes)) == 1;
  const bool updated = initialized &&
      (encrypt ? EVP_EncryptUpdate(context.get(), outputBytes, &firstSize,
                                   inputBytes, static_cast<int>(input.size()))
               : EVP_DecryptUpdate(context.get(), outputBytes, &firstSize,
                                   inputBytes, static_cast<int>(input.size()))) == 1;
  const bool finalized = updated &&
      (encrypt ? EVP_EncryptFinal_ex(context.get(), outputBytes + firstSize,
                                     &finalSize)
               : EVP_DecryptFinal_ex(context.get(), outputBytes + firstSize,
                                     &finalSize)) == 1;
  if (!finalized) {
    sodium_memzero(output.data(), static_cast<size_t>(output.size()));
    throw std::invalid_argument("Secret Service payload could not be decrypted");
  }
  output.resize(firstSize + finalSize);
  return output;
}

}  // namespace

struct SecretSessions::Session final {
  QString owner;
  QString algorithm;
  QByteArray key;

  ~Session() {
    if (!key.isEmpty()) OPENSSL_cleanse(key.data(), static_cast<size_t>(key.size()));
  }
};

QString SecretSessions::open(const QString& algorithm, const QByteArray& input,
                             const QString& uniqueBusName, QByteArray* output) {
  if (uniqueBusName.isEmpty() || !uniqueBusName.startsWith(QLatin1Char(':')) ||
      output == nullptr) {
    throw std::invalid_argument("Secret Service session requires an authenticated D-Bus caller");
  }

  auto session = std::make_shared<Session>();
  session->owner = uniqueBusName;
  if (algorithm == QLatin1String(kPlainAlgorithm)) {
    if (!input.isEmpty()) {
      throw std::invalid_argument("plain Secret Service sessions require empty input");
    }
    session->algorithm = QLatin1String(kPlainAlgorithm);
    output->clear();
  } else if (algorithm == QLatin1String(kDhAlgorithm)) {
    if (input.isEmpty() || input.size() > kDhPublicKeyBytes) {
      throw std::invalid_argument("invalid Secret Service DH public key");
    }
    auto [key, serverPublicKey] = deriveSessionKey(input);
    session->key = std::move(key);
    session->algorithm = QLatin1String(kDhAlgorithm);
    *output = std::move(serverPublicKey);
  } else {
    throw std::invalid_argument("unsupported Secret Service session algorithm");
  }

  const QString path = QStringLiteral("/org/freedesktop/secrets/session/s%1")
                           .arg(QUuid::createUuid().toString(QUuid::Id128));
  m_sessions.insert(path, std::move(session));
  return path;
}

bool SecretSessions::valid(const QString& path,
                           const QString& uniqueBusName) const {
  const auto session = m_sessions.constFind(path);
  return session != m_sessions.cend() && session.value() &&
         session.value()->owner == uniqueBusName;
}

QByteArray SecretSessions::encrypt(const QString& path,
                                   const QString& uniqueBusName,
                                   const QByteArray& plaintext,
                                   QByteArray* parameters) const {
  if (parameters == nullptr || !valid(path, uniqueBusName)) {
    throw std::invalid_argument("Secret Service session is invalid");
  }
  if (plaintext.size() > kMaxSecretBytes) {
    throw std::invalid_argument("Secret Service payload exceeds the 32 MiB limit");
  }
  const auto session = m_sessions.value(path);
  if (session->algorithm == QLatin1String(kPlainAlgorithm)) {
    parameters->clear();
    return QByteArray(plaintext.constData(), plaintext.size());
  }
  *parameters = QByteArray(kIvBytes, Qt::Uninitialized);
  if (RAND_bytes(reinterpret_cast<unsigned char*>(parameters->data()),
                  static_cast<int>(parameters->size())) != 1) {
    parameters->clear();
    cryptoError("cannot create Secret Service transfer parameters");
  }
  try {
    return crypt(session->key, plaintext, *parameters, true);
  } catch (...) {
    sodium_memzero(parameters->data(), static_cast<size_t>(parameters->size()));
    parameters->clear();
    throw;
  }
}

QByteArray SecretSessions::decrypt(const QString& path,
                                   const QString& uniqueBusName,
                                   const QByteArray& parameters,
                                   const QByteArray& ciphertext) const {
  if (!valid(path, uniqueBusName)) {
    throw std::invalid_argument("Secret Service session is invalid");
  }
  const auto session = m_sessions.value(path);
  if (session->algorithm == QLatin1String(kPlainAlgorithm)) {
    if (!parameters.isEmpty() || ciphertext.size() > kMaxSecretBytes) {
      throw std::invalid_argument("invalid plain Secret Service payload");
    }
    return QByteArray(ciphertext.constData(), ciphertext.size());
  }
  if (parameters.size() != kIvBytes ||
      ciphertext.size() > kMaxSecretBytes + EVP_MAX_BLOCK_LENGTH) {
    throw std::invalid_argument("invalid encrypted Secret Service payload");
  }
  QByteArray plaintext = crypt(session->key, ciphertext, parameters, false);
  if (plaintext.size() > kMaxSecretBytes) {
    sodium_memzero(plaintext.data(), static_cast<size_t>(plaintext.size()));
    throw std::invalid_argument("Secret Service payload exceeds the 32 MiB limit");
  }
  return plaintext;
}

bool SecretSessions::close(const QString& path,
                           const QString& uniqueBusName) {
  if (!valid(path, uniqueBusName)) return false;
  m_sessions.remove(path);
  return true;
}

QStringList SecretSessions::paths() const {
  return m_sessions.keys();
}

void SecretSessions::closeOwner(const QString& uniqueBusName) {
  for (auto it = m_sessions.begin(); it != m_sessions.end();) {
    if (it.value() && it.value()->owner == uniqueBusName) {
      it = m_sessions.erase(it);
    } else {
      ++it;
    }
  }
}

}  // namespace omasecrets
