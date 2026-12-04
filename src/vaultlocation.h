#pragma once

#include <QString>

namespace omasecrets {

[[nodiscard]] QString defaultVaultPath();
[[nodiscard]] QString preferredVaultPath();
void rememberVaultPath(const QString& path);

}  // namespace omasecrets
