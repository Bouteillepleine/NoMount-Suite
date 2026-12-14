#!/system/bin/sh
# Sourced by the KernelSU / APatch installer for every other module. The exports tell its
# customize.sh that a metamodule serves its files; the install itself is the default one.
if [ "$KSU" = true ]; then
    export KSU_HAS_METAMODULE=true
    export KSU_METAMODULE=meta-nomount
fi
if [ "$APATCH" = true ]; then
    export APATCH_HAS_METAMODULE=true
    export APATCH_METAMODULE=meta-nomount
fi
install_module
