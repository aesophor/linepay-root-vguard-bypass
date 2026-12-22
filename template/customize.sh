# Runs at install time inside the KernelSU/Magisk module installer.
ui_print "- vGuard Bypass (LINE Pay)"
ui_print "- Zygisk module: neutralises SELinux-policy root detection"

if [ "$ARCH" != "arm64" ]; then
  ui_print "! This module is arm64 only."
  abort "! Unsupported arch: $ARCH"
fi

# The framework copies everything else (zygisk/, module.prop) automatically.
ui_print "- Installed. Reboot, then launch LINE Pay."
