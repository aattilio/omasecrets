#pragma once

#include <QByteArrayView>

#include <vector>

class SecureBytes final {
 public:
  SecureBytes() = default;
  explicit SecureBytes(qsizetype size);
  ~SecureBytes();

  SecureBytes(const SecureBytes&) = delete;
  SecureBytes& operator=(const SecureBytes&) = delete;
  SecureBytes(SecureBytes&& other) noexcept;
  SecureBytes& operator=(SecureBytes&& other) noexcept;

  [[nodiscard]] QByteArrayView view() const;
  [[nodiscard]] qsizetype size() const;
  [[nodiscard]] bool isEmpty() const;
  [[nodiscard]] char* data();
  [[nodiscard]] const char* data() const;
  void resize(qsizetype size);
  void clear() noexcept;

 private:
  std::vector<char> m_bytes;
};
