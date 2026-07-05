/*
 * evasion.yar — static anti-analysis / sandbox-evasion recognition.
 *
 * A hit is an EVASION INDICATOR (ATT&CK T1633-adjacent), NEVER automatic malice:
 * banking, DRM and anti-cheat apps legitimately harden against instrumentation.
 * Rules require a CLUSTER of tokens (2+) to fire, so a single incidental string
 * (e.g. the word "frida" in a comment) does not raise a flag.
 */

rule evasion_emulator_checks
{
    meta:
        note = "emulator/sandbox fingerprint probes — evasion indicator, not a verdict"
    strings:
        $a = "ro.kernel.qemu"
        $b = "goldfish"
        $c = "ranchu"
        $d = "generic_x86"
        $e = "/dev/socket/qemud"
        $f = "vbox86"
        $g = "sdk_gphone"
    condition:
        2 of them
}

rule evasion_root_checks
{
    meta:
        note = "root-detection probes — evasion indicator, not a verdict"
    strings:
        $a = "/system/bin/su"
        $b = "/system/xbin/su"
        $c = "Superuser.apk"
        $d = "com.topjohnwu.magisk"
        $e = "eu.chainfire.supersu"
        $f = "test-keys"
        $g = "RootBeer"
    condition:
        2 of them
}

rule evasion_anti_instrumentation
{
    meta:
        note = "Frida/Xposed/anti-debug probes — evasion indicator, not a verdict"
    strings:
        $a = "frida"
        $b = "gum-js-loop"
        $c = "re.frida.server"
        $d = "de.robv.android.xposed"
        $e = "XposedBridge"
        $f = "TracerPid"
        $g = "/proc/self/maps"
    condition:
        2 of them
}
