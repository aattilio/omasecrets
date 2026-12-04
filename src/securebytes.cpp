#include "securebytes.h"

#include <sodium.h>

#include <utility>
#include <stdexcept>

namespace {

size_t checkedSize(qsizetype size) {
  if (size < 0) throw std::invalid_argument("secure buffer size is negative");
  return static_cast<size_t>(size);
}

}  // namespace

SecureBytes::SecureBytes(qsizetype size)
    : m_bytes(checkedSize(size), '\0') {}

SecureBytes::~SecureBytes() { clear(); }

SecureBytes::SecureBytes(SecureBytes&& other) noexcept
    : m_bytes(std::move(other.m_bytes)) {
  if (!other.m_bytes.empty()) sodium_memzero(other.m_bytes.data(), other.m_bytes.size());
  other.m_bytes.clear();
}

SecureBytes& SecureBytes::operator=(SecureBytes&& other) noexcept {
  if (this == &other) return *this;
  clear();
  m_bytes = std::move(other.m_bytes);
  if (!other.m_bytes.empty()) sodium_memzero(other.m_bytes.data(), other.m_bytes.size());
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

void SecureBytes::resize(qsizetype size) {
  if (size < 0) throw std::invalid_argument("secure buffer size must not be negative");
  if (size < this->size()) {
    sodium_memzero(m_bytes.data() + size, static_cast<size_t>(this->size() - size));
  }
  m_bytes.resize(static_cast<size_t>(size));
}

void SecureBytes::clear() noexcept {
  if (!m_bytes.empty()) sodium_memzero(m_bytes.data(), m_bytes.size());
  m_bytes.clear();
}
