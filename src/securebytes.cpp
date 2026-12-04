#include "securebytes.h"

#include <sodium.h>

#include <utility>

SecureBytes::SecureBytes(QByteArray&& bytes) : m_bytes(std::move(bytes)) {}

SecureBytes::~SecureBytes() { clear(); }

SecureBytes::SecureBytes(SecureBytes&& other) noexcept
    : m_bytes(std::move(other.m_bytes)) {}

SecureBytes& SecureBytes::operator=(SecureBytes&& other) noexcept {
  if (this == &other) return *this;
  clear();
  m_bytes = std::move(other.m_bytes);
  return *this;
}

QByteArrayView SecureBytes::view() const {
  return QByteArrayView(m_bytes.constData(), m_bytes.size());
}

qsizetype SecureBytes::size() const { return m_bytes.size(); }

bool SecureBytes::isEmpty() const { return m_bytes.isEmpty(); }

void SecureBytes::clear() noexcept {
  if (!m_bytes.isEmpty()) sodium_memzero(m_bytes.data(), static_cast<size_t>(m_bytes.size()));
  m_bytes.clear();
}
