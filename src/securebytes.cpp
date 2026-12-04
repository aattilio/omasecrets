#include "securebytes.h"

#include <sodium.h>

#include <utility>

SecureBytes::SecureBytes(qsizetype size)
    : m_bytes(static_cast<size_t>(size), '\0') {}

SecureBytes::~SecureBytes() { clear(); }

SecureBytes::SecureBytes(SecureBytes&& other) noexcept
    : m_bytes(std::move(other.m_bytes)) {
  other.m_bytes.clear();
}

SecureBytes& SecureBytes::operator=(SecureBytes&& other) noexcept {
  if (this == &other) return *this;
  clear();
  m_bytes = std::move(other.m_bytes);
  other.m_bytes.clear();
  return *this;
}

QByteArrayView SecureBytes::view() const {
  return QByteArrayView(m_bytes.data(), static_cast<qsizetype>(m_bytes.size()));
}

qsizetype SecureBytes::size() const { return static_cast<qsizetype>(m_bytes.size()); }

bool SecureBytes::isEmpty() const { return m_bytes.empty(); }

char* SecureBytes::data() { return m_bytes.data(); }

const char* SecureBytes::data() const { return m_bytes.data(); }

void SecureBytes::clear() noexcept {
  if (!m_bytes.empty()) sodium_memzero(m_bytes.data(), m_bytes.size());
  m_bytes.clear();
}
