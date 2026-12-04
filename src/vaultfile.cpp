#include "vaultfile.h"

#include <sodium.h>

#include <QFile>
#include <QFileInfo>

#include <array>
#include <cerrno>
#include <cstring>
#include <stdexcept>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <fcntl.h>

namespace omasecrets {
namespace {

constexpr qsizetype kMaxVaultBytes =
    64 * 1024 * 1024 + 128;

class Fd final {
 public:
  explicit Fd(int value = -1) : m_value(value) {}
  ~Fd() { if (m_value >= 0) ::close(m_value); }
  Fd(const Fd&) = delete;
  Fd& operator=(const Fd&) = delete;
  Fd(Fd&& other) noexcept : m_value(other.release()) {}
  Fd& operator=(Fd&& other) noexcept {
    if (this == &other) return *this;
    if (m_value >= 0) ::close(m_value);
    m_value = other.release();
    return *this;
  }
  [[nodiscard]] int get() const { return m_value; }
  [[nodiscard]] int release() {
    const int value = m_value;
    m_value = -1;
    return value;
  }

 private:
  int m_value;
};

[[noreturn]] void fail(const char* operation) {
  throw std::runtime_error(std::string(operation) + ": " + std::strerror(errno));
}

QByteArray nativePath(const QString& path) {
  const QByteArray encoded = QFile::encodeName(path);
  if (encoded.isEmpty() || encoded.contains('\0')) {
    throw std::invalid_argument("vault path is empty or invalid");
  }
  return encoded;
}

struct ParentDirectory {
  Fd fd;
  QByteArray name;
};

ParentDirectory openParent(const QString& path, bool create) {
  const QString directory = QFileInfo(path).path();
  const QByteArray nativeDirectory = nativePath(directory);
  Fd fd(::open(nativeDirectory.startsWith('/') ? "/" : ".",
               O_RDONLY | O_DIRECTORY | O_CLOEXEC));
  if (fd.get() < 0) fail("open vault path root");
  const auto components = nativeDirectory.split('/');
  for (const QByteArray& component : components) {
    if (component.isEmpty() || component == ".") continue;
    if (component == "..") {
      throw std::invalid_argument("vault directory must not contain parent traversal");
    }
    int next = ::openat(fd.get(), component.constData(),
                        O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (next < 0 && errno == ENOENT && create) {
      if (::mkdirat(fd.get(), component.constData(), S_IRWXU) < 0 && errno != EEXIST) {
        fail("create private vault directory");
      }
      next = ::openat(fd.get(), component.constData(),
                      O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    }
    if (next < 0) fail("open vault directory component");
    fd = Fd(next);
  }
  struct stat openedDirectory {};
  if (::fstat(fd.get(), &openedDirectory) < 0) fail("stat opened vault directory");
  if (!S_ISDIR(openedDirectory.st_mode) || openedDirectory.st_uid != ::geteuid() ||
      (openedDirectory.st_mode & (S_IWGRP | S_IWOTH)) != 0) {
    throw std::runtime_error("opened vault directory is writable by another user");
  }
  const QByteArray nativeFile = nativePath(QFileInfo(path).fileName());
  if (nativeFile == "." || nativeFile == ".." || nativeFile.contains('/')) {
    throw std::invalid_argument("vault file name is invalid");
  }
  return {std::move(fd), nativeFile};
}

void verifyRegularPrivateFile(const struct stat& info) {
  if (!S_ISREG(info.st_mode) || info.st_uid != ::geteuid() ||
      (info.st_mode & (S_IXUSR | S_IRWXG | S_IRWXO)) != 0 ||
      (info.st_mode & S_IRUSR) == 0) {
    throw std::runtime_error("vault file must be regular, user-owned, and mode 0600");
  }
}

void writeAll(int fd, const char* data, qsizetype size) {
  qsizetype offset = 0;
  while (offset < size) {
    const auto count = ::write(fd, data + offset, static_cast<size_t>(size - offset));
    if (count > 0) {
      offset += count;
    } else if (count < 0 && errno == EINTR) {
      continue;
    } else {
      fail("write vault ciphertext");
    }
  }
}

}  // namespace

std::optional<QByteArray> VaultFile::read(const QString& path) {
  if (!QFileInfo::exists(QFileInfo(path).path())) return std::nullopt;
  auto parent = openParent(path, false);
  Fd file(::openat(parent.fd.get(), parent.name.constData(),
                   O_RDONLY | O_CLOEXEC | O_NOFOLLOW));
  if (file.get() < 0) {
    if (errno == ENOENT) return std::nullopt;
    fail("open vault file");
  }
  struct stat info {};
  if (::fstat(file.get(), &info) < 0) fail("stat vault file");
  verifyRegularPrivateFile(info);
  if (info.st_size < 0 || info.st_size > kMaxVaultBytes) {
    throw std::runtime_error("vault file exceeds the 64 MiB limit");
  }
  QByteArray data(static_cast<qsizetype>(info.st_size), Qt::Uninitialized);
  qsizetype offset = 0;
  while (offset < data.size()) {
    const auto count = ::read(file.get(), data.data() + offset,
                              static_cast<size_t>(data.size() - offset));
    if (count > 0) {
      offset += count;
    } else if (count < 0 && errno == EINTR) {
      continue;
    } else if (count == 0) {
      throw std::runtime_error("vault file changed while being read");
    } else {
      fail("read vault file");
    }
  }
  return data;
}

bool VaultFile::backup(const QString& sourcePath, const QString& backupPath) {
  const auto original = read(sourcePath);
  if (!original) return false;
  if (read(backupPath)) throw std::runtime_error("vault backup path already exists");
  write(backupPath, *original);
  const auto backup = read(backupPath);
  if (!backup || *backup != *original) {
    throw std::runtime_error("encrypted vault backup verification failed");
  }
  return true;
}

void VaultFile::write(const QString& path, QByteArrayView ciphertext) {
  if (sodium_init() < 0) {
    throw std::runtime_error("libsodium initialization failed");
  }
  if (ciphertext.isEmpty() || ciphertext.size() > kMaxVaultBytes) {
    throw std::invalid_argument("vault ciphertext is empty or exceeds the 64 MiB limit");
  }
  auto parent = openParent(path, true);
  struct stat existing {};
  if (::fstatat(parent.fd.get(), parent.name.constData(), &existing,
                AT_SYMLINK_NOFOLLOW) == 0) {
    verifyRegularPrivateFile(existing);
  } else if (errno != ENOENT) {
    fail("inspect existing vault file");
  }

  std::array<unsigned char, 16> randomName{};
  randombytes_buf(randomName.data(), randomName.size());
  const QByteArray temporaryName = QByteArray(".omasecrets-") +
      QByteArray(reinterpret_cast<const char*>(randomName.data()), randomName.size()).toHex();
  Fd temporary(::openat(parent.fd.get(), temporaryName.constData(),
                        O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW,
                        S_IRUSR | S_IWUSR));
  if (temporary.get() < 0) fail("create temporary vault file");
  bool renamed = false;
  try {
    writeAll(temporary.get(), ciphertext.data(), ciphertext.size());
    if (::fsync(temporary.get()) < 0) fail("sync temporary vault file");
    if (::renameat(parent.fd.get(), temporaryName.constData(), parent.fd.get(),
                   parent.name.constData()) < 0) {
      fail("replace vault file");
    }
    renamed = true;
    if (::fsync(parent.fd.get()) < 0) fail("sync vault directory");
  } catch (...) {
    if (!renamed) ::unlinkat(parent.fd.get(), temporaryName.constData(), 0);
    throw;
  }
}

}  // namespace omasecrets
