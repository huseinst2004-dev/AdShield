# يبني APK موقّعاً للإصدار. يُشغَّل في الطرفية ويطلب كلمة المرور منك مباشرة
# (لا تُحفظ في أي ملف). أول مرة ينشئ مفتاح التوقيع، وبعدها يعيد استعماله.
#
# مهم: احتفظ بنسخة احتياطية من signing\adshield-release.jks وبكلمته خارج الحاسبة.
# من يفقدهما لا يستطيع إصدار تحديث يثبّته المستخدمون فوق النسخة القديمة.
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$ks = Join-Path $root 'signing\adshield-release.jks'
$jbr = 'C:\Program Files\Android\Android Studio\jbr'
$env:JAVA_HOME = $jbr
$env:Path = "$jbr\bin;$env:Path"

New-Item -ItemType Directory -Force (Join-Path $root 'signing') | Out-Null
$sec = Read-Host 'اكتب كلمة مرور مفتاح التوقيع' -AsSecureString
$pass = [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec))

if (-not (Test-Path $ks)) {
    Write-Host 'إنشاء مفتاح توقيع جديد...'
    & keytool -genkeypair -v -keystore $ks -alias adshield -keyalg RSA -keysize 4096 -validity 10000 `
        -storepass $pass -keypass $pass -dname 'CN=Hussein A. Al-hilaly, O=AdShield, C=IQ'
    if ($LASTEXITCODE -ne 0) { throw 'فشل إنشاء المفتاح' }
}

$env:ADSHIELD_KS = $ks
$env:ADSHIELD_KS_PASS = $pass

$gradle = (Get-ChildItem "$HOME\.gradle\wrapper\dists\gradle-9.6.0-bin\*\gradle-9.6.0\bin\gradle.bat" | Select-Object -First 1).FullName
& $gradle --no-daemon -q assembleRelease
if ($LASTEXITCODE -ne 0) { throw 'فشل البناء' }

$apk = Join-Path $root 'app\build\outputs\apk\release\app-release.apk'
New-Item -ItemType Directory -Force (Join-Path $root 'releases') | Out-Null
$out = Join-Path $root 'releases\AdShield-1.0.0.apk'
Copy-Item $apk $out -Force
$sha = (Get-FileHash $out -Algorithm SHA256).Hash.ToLower()
"$sha  AdShield-1.0.0.apk" | Set-Content (Join-Path $root 'releases\AdShield-1.0.0.apk.sha256')
Write-Host "تم: $out"
Write-Host "SHA-256: $sha"
Remove-Variable pass
