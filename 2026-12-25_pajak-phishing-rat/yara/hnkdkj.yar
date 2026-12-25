import "pe"

rule HNKDKJ_Sideload_DLL_libEGL
{
    meta:
        author = "rwx4m"
        date = "2026-12-25"
        description = "nvdaHelperRemote.dll palsu: libEGL dimodifikasi (berkas di disk)"
        reference = "https://sudo-rwx4m.my.id/phishing-pajak"
    strings:
        $pdb = "libEGL.dll.pdb" ascii
    condition:
        uint16(0) == 0x5A4D and $pdb and
        pe.exports("injection_initialize") and pe.exports("injection_terminate")
}

rule HNKDKJ_Stage2_ZQDS
{
    meta:
        author = "rwx4m"
        date = "2026-12-25"
        description = "Tahap kedua (ZQDS) setelah didekode, atau di memori"
        reference = "https://sudo-rwx4m.my.id/phishing-pajak"
    strings:
        $pdb = "\\ZQDS\\x64\\Release\\ZQDS.pdb" ascii
        $m1 = "Global\\kkctsbnn" ascii wide
        $m2 = "Global\\ShitSetupOn26126k" ascii wide
        $svc = "MixedSvc" ascii wide
        $desc = "Manager the Mixed Reality functionality" ascii wide
        $path = "Windows Media Player\\Mixed Reality.exe" ascii wide nocase
        $url = "julongddc.com/edenc.jpg" ascii wide
    condition:
        $pdb or $url or any of ($m*) or 2 of ($svc, $desc, $path)
}

rule HNKDKJ_C2_Strings
{
    meta:
        author = "rwx4m"
        date = "2026-12-25"
        description = "Muatan akhir yang memuat alamat server kendali (sudah didekripsi atau di memori)"
        reference = "https://sudo-rwx4m.my.id/phishing-pajak"
    strings:
        $c1 = "kkxqbh.top" ascii wide nocase
        $c2 = "edenco.cc" ascii wide nocase
    condition:
        any of them
}

rule HNKDKJ_DotNet_Client_a8970
{
    meta:
        author = "rwx4m"
        date = "2026-12-25"
        description = "Klien .NET (a8970), berkas di disk. Penanda khusus untuk build ini"
        reference = "https://sudo-rwx4m.my.id/phishing-pajak"
    strings:
        $n = "a8970" ascii fullword
        $t1 = "CIGM8bLdsQFrDt4B6d" ascii wide
        $t2 = "b1PUEnRUmw1InZpeU3" ascii wide
        $t3 = "Zm94G8xWOofYo7xrTe" ascii wide
        $t4 = "FonjM6XOkxTWuE5WrY" ascii wide
    condition:
        uint16(0) == 0x5A4D and ($n and 1 of ($t*) or 3 of ($t*))
}

rule HNKDKJ_Penanda_Berkas
{
    meta:
        author = "rwx4m"
        date = "2026-12-25"
        description = "Nama berkas penanda (tahap 5 dan payload 6)"
    strings:
        $a = "c:\\kkooPPP" ascii wide nocase
        $b = "c:\\kkqqexit" ascii wide nocase
    condition:
        any of them
}
