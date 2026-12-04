#include "vaultsession.h"

#include "vaultfile.h"

#include <stdexcept>
#include <utility>

namespace omasecrets {

VaultSession::VaultSession(QString path) : m_path(std::move(path)) {
  if (m_path.isEmpty()) throw std::invalid_argument("vault path must not be empty");
}

VaultSession::~VaultSession() { lock(); }

bool VaultSession::exists() const { return VaultFile::read(m_path).has_value(); }

bool VaultSession::nativeFormatExists() const {
  const auto ciphertext = VaultFile::read(m_path);
  return ciphertext && VaultCipher::isNativeCiphertext(*ciphertext);
}

const QString& VaultSession::path() const { return m_path; }

bool VaultSession::unlocked() const { return m_key.has_value(); }

QByteArrayView VaultSession::document() const {
  if (!unlocked()) throw std::logic_error("vault is locked");
  return m_document.view();
}

void VaultSession::create(SecureBytes password, SecureBytes initialDocument) {
  if (unlocked()) throw std::logic_error("vault is already unlocked");
  if (exists()) throw std::runtime_error("vault already exists");
  auto sealed = VaultCipher::seal(password.view(), initialDocument.view());
  VaultFile::write(m_path, sealed.ciphertext);
  m_key.emplace(std::move(sealed.key));
  m_document = std::move(initialDocument);
}

void VaultSession::adoptExisting(SecureBytes password, SecureBytes initialDocument) {
  if (unlocked()) throw std::logic_error("vault is already unlocked");
  if (!exists()) throw std::runtime_error("existing vault disappeared before adoption");
  auto sealed = VaultCipher::seal(password.view(), initialDocument.view());
  VaultFile::write(m_path, sealed.ciphertext);
  m_key.emplace(std::move(sealed.key));
  m_document = std::move(initialDocument);
}

bool VaultSession::unlock(SecureBytes password) {
  lock();
  const auto ciphertext = VaultFile::read(m_path);
  if (!ciphertext) return false;
  auto opened = VaultCipher::open(password.view(), *ciphertext);
  if (!opened) return false;
  m_document = std::move(opened->plaintext);
  m_key.emplace(std::move(opened->key));
  return true;
}

void VaultSession::replaceDocument(SecureBytes document) {
  if (!unlocked()) throw std::logic_error("vault is locked");
  const auto ciphertext = VaultCipher::reseal(*m_key, document.view());
  VaultFile::write(m_path, ciphertext);
  m_document = std::move(document);
}

void VaultSession::lock() noexcept {
  m_document.clear();
  m_key.reset();
}

}  // namespace omasecrets
