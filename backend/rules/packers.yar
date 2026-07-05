/*
 * packers.yar — commercial Android packer / protector recognition.
 *
 * Scanned against raw DEX bytes, native .so bytes, and staged assets.
 * A hit is an OBFUSCATION HINT ("static IOCs are likely encrypted; rely on dynamic
 * recovery"), NEVER a maliciousness verdict — banking / DRM / anti-cheat apps
 * legitimately pack. Rule names describe the packer, not a judgement.
 * Kept conservative (packer-specific tokens) to avoid false positives.
 */

rule packer_qihoo_jiagu
{
    meta:
        family = "Qihoo 360 Jiagu"
        note = "obfuscation hint, not a verdict"
    strings:
        $a = "libjiagu"
        $b = "jiagu"
        $c = "com.qihoo.util"
        $d = "libprotectClass"
    condition:
        any of them
}

rule packer_bangcle_secshell
{
    meta:
        family = "Bangcle / SecShell / SecNeo"
    strings:
        $a = "libsecexe"
        $b = "libsecmain"
        $c = "libSecShell"
        $d = "libsecneo"
        $e = "com.secneo"
        $f = "libDexHelper"
    condition:
        any of them
}

rule packer_tencent_legu
{
    meta:
        family = "Tencent Legu / Mobile Protect"
    strings:
        $a = "libshella"
        $b = "libshellx"
        $c = "libtup.so"
        $d = "com.tencent.StubShell"
        $e = "libtosprotection"
    condition:
        any of them
}

rule packer_dexprotector
{
    meta:
        family = "DexProtector (Licel)"
    strings:
        $a = "libdexprotector"
        $b = "dexprotector"
        $c = "com.licel.dexprotector"
    condition:
        any of them
}

rule packer_ijiami
{
    meta:
        family = "Ijiami"
    strings:
        $a = "ijiami"
        $b = "libexecmain"
        $c = "assets/ijiami.dat"
        $d = "com.shell.SuperApplication"
    condition:
        any of them
}

rule packer_baidu_protect
{
    meta:
        family = "Baidu Protect"
    strings:
        $a = "libbaiduprotect"
        $b = "libprotectClass"
        $c = "com.baidu.protect"
    condition:
        any of them
}

rule packer_alibaba_protect
{
    meta:
        family = "Alibaba / Ali-protect / SecurityGuard"
    strings:
        $a = "libmobisec"
        $b = "libsgmain"
        $c = "libsgSecurityBody"
        $d = "aliprotect"
    condition:
        any of them
}

rule rasp_promon_appsealing_dexguard
{
    meta:
        family = "RASP shield (Promon / AppSealing / DexGuard / Arxan)"
        note = "hardening SDK — common in legitimate banking/DRM apps"
    strings:
        $a = "libshield.so"
        $b = "AppSealing"
        $c = "com.promon"
        $d = "libdexguard"
        $e = "com.arxan"
        $f = "libcovault"
    condition:
        any of them
}

rule staged_encrypted_payload
{
    meta:
        family = "generic staged/encrypted payload"
        note = "secondary code hidden for a runtime loader"
    strings:
        $a = "assets/classes0.jar"
        $b = "assets/0OO00l111l1l.dex" nocase
        $c = "assets/data.dat"
        $d = "assets/f0.zip"
        $e = "libjgclassload"
    condition:
        any of them
}
