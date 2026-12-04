#pragma once

#include <QByteArray>
#include <QByteArrayView>

class SecureBytes final {
 public:
  SecureBytes() = default;
  explicit SecureBytes(QByteArray&& bytes);
  ~SecureBytes();

  SecureBytes(const SecureBytes&) = delete;
  SecureBytes& operator=(const SecureBytes&) = delete;
  SecureBytes(SecureBytes&& other) noexcept;
  SecureBytes& operator=(SecureBytes&& other) noexcept;

  [[nodiscard]] QByteArrayView view() const;
  [[nodiscard]] qsizetype size() const;
  [[nodiscard]] bool isEmpty() const;
  void clear() noexcept;

 private:
  QByteArray m_bytes;
};
