#!/bin/bash
# shellcheck disable=SC2154 # moddir, systemdsystemunitdir et initdir viennent de dracut
# Module dracut : saisie de la clé de secours du disque sur un clavier USB, et nulle part ailleurs.
# /etc/modprobe.d/hid.conf (usbsas-hid) interdit les pilotes de clavier à la borne ET dans son initramfs :
# sans ce module, la clé de secours ne peut être saisie qu'au clavier PS/2.
check() { return 0; }
depends() { echo systemd-ask-password; }
installkernel() { hostonly='' instmods hid usbhid hid-generic; }
install() {
    local u
    inst_multiple modprobe sleep sed tr /usr/lib/systemd/systemd-reply-password
    inst_script "$moddir/barbacane-clavier" /usr/lib/barbacane/barbacane-clavier
    inst_script "$moddir/barbacane-cle" /usr/lib/barbacane/barbacane-cle
    for u in barbacane-clavier.path barbacane-clavier.service barbacane-cle.service; do
        inst_simple "$moddir/$u" "$systemdsystemunitdir/$u"
    done
    mkdir -p "$initdir/$systemdsystemunitdir/sysinit.target.wants"
    ln -sf ../barbacane-clavier.path "$initdir/$systemdsystemunitdir/sysinit.target.wants/barbacane-clavier.path"
    # barbacane-cle remplace l'agent de systemd, gardé seulement en secours (OnFailure).
    rm -f "$initdir/$systemdsystemunitdir/sysinit.target.wants/systemd-ask-password-console.path"
}
