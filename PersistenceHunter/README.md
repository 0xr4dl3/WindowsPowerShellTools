# r4dl3 | Persistence Hunter

Tək fayldan ibarət, **yalnız oxuma (read-only)** Windows "persistence audit" aləti. Sistemdə proqramların yenidən açılışdan sonra avtomatik işə düşməsi üçün istifadə olunan bütün bilinən yerləri (Run açarları, Winlogon, IFEO, AppInit_DLLs, COM hijacking, Scheduled Tasks, Services, Startup qovluqları, WMI abunəlikləri, BITS işləri, Accessibility binary-ləri, PowerShell profilləri) tarayır, hər tapıntını qiymətləndirir və HTML/JSON/CSV hesabat yaradır.

## Bu alət nə üçündür

Zərərli proqramlar çox vaxt sistemə birbaşa fayl kimi yox, "hər yenidən açılışda avtomatik işə düşmə" mexanizmləri vasitəsilə yerləşir (persistence). Bu alət sistemdəki bütün bilinən persistence nöqtələrini bir yerə toplayır, hər girişin arxasında həqiqətən hansı faylın işlədiyini müəyyənləşdirir, həmin faylın rəqəmsal imzasını (Authenticode) və yerləşdiyi qovluğu yoxlayır və şübhəli ola biləcək girişləri ayırd edir ki, siz onlara əl ilə baxasınız.

Alət qərar vermir, yalnız **prioritetləşdirilmiş siyahı** təqdim edir.

## Əhatə

- Run / RunOnce / RunServices(Once) açarları (HKLM + HKCU + yüklənmiş HKU hive-ları + Wow6432Node)
- Policies\Explorer\Run
- Winlogon (Userinit, Shell, Taskman, AppSetup, VmApplet) — həm sistem, həm də istifadəçi səviyyəsində
- IFEO Debugger + SilentProcessExit\MonitorProcess
- AppInit_DLLs (+ LoadAppInit_DLLs vəziyyəti) və köhnə Load/Run dəyərləri
- COM hijacking (istifadəçi səviyyəli CLSID-lərin HKLM qeydini üstələməsi)
- Scheduled Tasks (COM-handler əməliyyatları daxil)
- Services (svchost ServiceDll, svchost adının maskalanması, dırnaqsız yol, qeyri-standart qovluq)
- Startup qovluqları (bütün profillər)
- WMI Event Subscription-lar (Administrator tələb edir)
- BITS işləri
- Accessibility binary-ləri (sethc, utilman, osk və s. əvəzlənməsi)
- PowerShell profilləri (5.1 və 7, bütün profil yolları)

## Qiymətləndirmə

Hər tapıntı bir xal alır:

| Siqnal | Xal |
|---|---|
| İmzasız fayl | +3 |
| İmza mövcud, amma hash uyğun gəlmir | +5 |
| Şübhəli qovluq (AppData, Temp, ProgramData, Downloads, \$Recycle.Bin və s.) | +3 |
| Arxasındakı fayl tapılmır | +3 |
| LOLBin işə salıcı (rundll32, mshta, powershell, certutil və s.) | +2 |
| Şübhəli arqumentlər (encoded command, hidden window, -ep bypass, download/exec, URL) | +4 |
| Kolektorun özünün baza xalı (məs. WMI consumer +5, IFEO debugger +5) | dəyişkən |
| Microsoft-un etibarlı imzası | -2 |

**Səviyyə:** High ≥ 6, Medium 3–5, Low < 3. Bütün tapıntılar (Low daxil) hesabatda göstərilir — heç nə sakitcə gizlədilmir.

## Təhlükəsizlik prinsipləri

- **Read-only**: heç bir registry, fayl və ya sistem parametrini silmir və ya dəyişmir. Yeganə yazma əməliyyatı — hesabat, log və (varsa) ZIP fayllarıdır, bunlar da yalnız `CreateNew` rejimi ilə yaradılır (mövcud fayl və ya qoyulmuş symlink heç vaxt üzərinə yazılmır).
- Taranan bütün məlumat (registry dəyərləri, əmr sətirləri, fayl adları) **etibarsız** kimi qəbul edilir: idarəetmə simvolları təmizlənir, uzunluq məhdudlaşdırılır, HTML kodlaşdırılır və CSP başlığı qoyulur, CSV xanaları formula-injection-dan qorunur.
- Taranan heç bir fayl və ya əmr **icra olunmur**.
- Xarici asılılıq yoxdur — yalnız Windows-un öz modulları istifadə olunur.
- Hər kolektor öz try/catch bloku ilə qorunur: bir giriş xəta versə, yalnız o giriş "skipped" sayılır, qalan siyahı skan davam edir.

## Nəticə faylları

Skript Desktop üzərində (və ya `-OutputDirectory` göstərilibsə, həmin qovluqda) `r4dl3_PersistenceHunter_<HOST>_<tarix_saat>` adlı **yeni** qovluq yaradır. Bu qovluqda:

- `*.html` / `*.json` / `*.csv` — seçilmiş formatda hesabat (defolt: HTML)
- `*.log` — skan logu
- `*_hashes.csv` — Medium/High tapıntıların arxasındakı faylların SHA-256 xülasəsi
- `*_UPLOAD_TO_VIRUSTOTAL.zip` — şübhəli faylların **köçürülmüş nüsxələri** (orijinal fayllar deyil), VirusTotal-a əl ilə yükləmək üçün hazır. **Heç nə avtomatik göndərilmir.**

## İşə salma

Skript imzalanmamışdır, ona görə Execution Policy-ni keçmək lazımdır:

```powershell
powershell -ExecutionPolicy Bypass -File .\r4dl3_PersistenceHunter.ps1
```

(Bu, yalnız cari proses üçün keçərlidir.) İstəsəniz, `Set-AuthenticodeSignature` ilə özünüz imzalaya bilərsiniz ki, AllSigned siyasəti olan sistemlərdə də işləsin.

`#Requires -RunAsAdministrator` **qəsdən** istifadə olunmayıb — alət Administrator olmadan da (azaldılmış əhatə ilə, bu aydın şəkildə hesabatda qeyd olunur) işləyə bilsin deyə. Tam əhatə üçün Administrator kimi işə salmaq tövsiyə olunur.

### Parametrlər

| Parametr | Təyinat |
|---|---|
| `-OutputDirectory <yol>` | Nəticə qovluğunun yaradılacağı yer (defolt: Desktop, alınmasa TEMP) |
| `-Format Html,Json,Csv` | Bir və ya bir neçə hesabat formatı (defolt: Html) |
| `-LogPath <fayl>` | Logun yazılacağı xüsusi yol |
| `-PassThru` | Tapıntı obyektlərini pipeline-a da qaytarır |

### Nümunələr

```powershell
# Standart skan, HTML hesabat, Desktop-da yeni qovluq
.\r4dl3_PersistenceHunter.ps1

# Admin kimi, bütün formatlarda, xüsusi qovluqda
.\r4dl3_PersistenceHunter.ps1 -Format Html,Json,Csv -OutputDirectory D:\Audits

# Tapıntıları birbaşa PowerShell-də emal etmək üçün
$findings = .\r4dl3_PersistenceHunter.ps1 -PassThru
$findings | Where-Object Level -eq 'High'
```

## Məhdudiyyətlər (əl ilə bilmək lazımdır)

- Administrator olmadan WMI Event Subscription yoxlaması və bəzi digər mənbələr keçilir — bu, hesabatda açıq şəkildə qeyd olunur.
- Yüklənməmiş istifadəçi profil hive-ları (çıxış etmiş istifadəçilər) skan edilmir.
- Bu, antivirus əvəzi deyil: yalnız **bilinən persistence mexanizmlərini** sadalayır və riski qiymətləndirir, həqiqi zərərli olub-olmadığına qərar vermir. Hər Medium/High tapıntı əl ilə yoxlanmalıdır (SHA-256-nı VirusTotal-da yoxlamaq daxil olmaqla).
- Constrained/Restricted Language Mode aşkarlanarsa, bəzi kolektorlar işləməyə bilər və bu, "Skipped" siyahısında qeyd olunur.

## Uyğunluq

Windows 10/11 və Server 2016+. PowerShell 5.1 (və 7-də də işləyir). Xarici modul tələb olunmur.
