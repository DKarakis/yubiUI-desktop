# yubiUI — Handoff

## 1. Proje özeti

macOS üzerinde çalışan, seçili **tek YubiKey** yönetimi ve iki cihazı sırayla karşılaştıran salt okunur kurtarma sihirbazı için geliştirilen masaüstü uygulaması.

Teknolojiler:

- Python 3.13
- PySide6 / Qt
- `yubikit==1.0.0b0` — beta sürüm; bilinçli olarak sabitlendi
- `zxing-cpp` — OATH QR görsellerini çözümleme
- `cryptography` — yubikit bağımlılığı; sertifika ve anahtar işlemleri
- Sistemdeki `ssh-keygen` — FIDO2 security-key SSH anahtarları
- `PyInstaller` — geliştirme bağımlılığı; macOS `.app` ve DMG paketleme
- `Ruff` — yalnızca geliştirme bağımlılığı; Python lint ve format

Arayüz Türkçe ve İngilizce destekler; sistem dili algılanır ve uygulama menüsünden seçim yapılabilir. Fonksiyon/değişken adları, docstring ve code comment'leri İngilizcedir. Açık/koyu tema ve macOS menü/kenar çubuğu desteği vardır.

## 2. Çalıştırma

Proje dizini:

```bash
cd /path/to/yubiUI
```

Bağımlılıkları eşitleme:

```bash
uv sync --frozen
```

Uygulama:

```bash
uv run --frozen python main.py
```

Temayı zorlamak:

```bash
YUBIUI_THEME=dark .venv/bin/python main.py
YUBIUI_THEME=light .venv/bin/python main.py
```

Doğrulama:

```bash
uv lock --check
uv sync --frozen
uv run --frozen ruff check .
uv run --frozen ruff format --check .
uv run --frozen python packaging/update_translations.py
uv run --frozen python -m compileall -q yubiui main.py smoke_test.py screenshot.py piv_recovery.py apple_passwords_piv.py packaging/*.py
uv run --frozen python smoke_test.py
```

Offscreen ekran görüntüleri:

```bash
YUBIUI_LANGUAGE=en YUBIUI_THEME=dark uv run --frozen python screenshot.py
YUBIUI_LANGUAGE=tr YUBIUI_THEME=light uv run --frozen python screenshot.py
```

`screenshot.py`, görüntüleri sistem geçici dizininde `yubiui-screenshots-*` klasörüne yazar.

Yerel `.app` ve imzasız DMG üretme:

```bash
uv run --frozen python packaging/build_macos.py
```

Çıktılar `dist/yubiUI.app` ve `dist/yubiUI-<sürüm>-unsigned.dmg` altında oluşur. İmzalama ve Apple'a notarization yüklemesi yalnızca kullanıcının açık onayı ve kendi kimlik bilgileriyle yapılır:

```bash
CODESIGN_IDENTITY="Developer ID Application: …" \
NOTARY_PROFILE="…" \
.venv/bin/python packaging/build_macos.py
```

## 3. Mevcut özellikler

Ana pencerede sekiz sayfa bulunur:

1. **Genel Bakış** — cihaz kimliği, seri/firmware ve etkin uygulamalar.
2. **Güvenlik Denetimi** — salt-okunur bulgular ve ilgili sayfaya geçiş.
3. **Authenticator** — OATH TOTP/HOTP hesapları ve kodlar.
4. **PIV** — PIN/PUK, anahtarlar, sertifikalar, CSR ve PIV SSH.
5. **OTP** — fiziksel Yubico OTP slot yapılandırmaları.
6. **FIDO2** — PIN, resident passkey listesi/silme ve FIDO2 SSH.
7. **OpenPGP** — anahtar yaşam döngüsü, touch, kart sahibi ve PIN.
8. **Gelişmiş** — USB/NFC uygulamaları, Always UV ve minimum FIDO2 PIN uzunluğu.

Sayfa kısayolları `Ctrl+1`–`Ctrl+8`, sayfa yenileme `Ctrl+R`.

### macOS tamamlayıcıları

- **Kurtarma sihirbazı** Genel Bakış düğmesi veya `Cihaz → Kurtarma sihirbazı…` ile açılır. Günlük ve yedek cihazı sırayla okur; model/firmware, etkin uygulamalar, OATH hesap sayısı, PIV slot doluluk türleri ve FIDO2 PIN durumunu karşılaştırır. Aynı fingerprint iki rolde kabul edilmez, cihaz değişince sonuç uygulanmaz. Profil yalnızca bellekte kalır ve sihirbaz kapanınca temizlenir; cihaza yazma, parola isteme veya secret kopyalama yoktur.
- **Dil seçimi** yubiUI menüsünde **System default / English / Türkçe** seçenekleriyle sunulur. Seçim `QSettings` altında `ui/language` olarak saklanır ve yeniden başlatmada uygulanır. `YUBIUI_LANGUAGE=en|tr|system` kayıtlı seçimi değiştirmeden geliştirme ve ekran görüntüsü için baypas sağlar.
- Menü çubuğunda cihaz durumu ve hızlı TOTP kopyalama. Menü, Authenticator sayfasının mevcut oturumunu kullanır; OATH kilitliyse ilgili sayfayı açar.
- USB HID erişimi macOS tarafından reddedilirse ortak hata diyaloğu Girdi İzleme iznini açıklar; ayar bağlantısı yalnızca kullanıcı tıklamasıyla açılır ve ham hata ayrıntılarda korunur. Kaynak/Terminal ile paketlenmiş uygulamanın izinleri ayrı değerlendirilir.
- Ad-hoc paketlerde değişen `cdhash`, Girdi İzleme izninin eski derlemeye bağlı kalmasına yol açar. Yerel geliştirmede aynı Developer ID kimliği kullanılır. Eski ad-hoc kayıt yalnızca kullanıcı onayıyla `tccutil reset ListenEvent app.yubiui` ile sıfırlanır ve imzalı uygulamaya izin yeniden verilir; başka uygulamaların izni değiştirilmez.
- Menü çubuğu ikonu şeffaf zeminli `trayTemplate.png` ve `QIcon.setIsMask(True)` kullanır; macOS açık/koyu menü rengine göre tek renk görünür. Uygulama ikonu bundan bağımsızdır.
- Menü çubuğu kullanılabilirken ana pencere kapandıktan sonra uygulama arka planda kalır; çıkış menüden yapılır.
- TOTP kodu geçerlilik sonunda, HOTP kodu 30 saniye sonra panodan temizlenir. Kullanıcı panoyu değiştirdiyse temizlik yapılmaz.
- İşlem geçmişi yalnızca zaman, sayfa, güvenli işlem etiketi ve başarı durumunu `QSettings` içinde tutar; son 200 kayıtla sınırlıdır. Ham hata, hesap adı, PIN/parola, secret ve private key saklanmaz.
- JSON tanılama raporu uygulama/sistem sürümleri, cihaz modeli/firmware ve kimliksiz denetim başlıklarını içerir. Seri numarası, fingerprint, credential metadata'sı ve ham hata içermez.
- İsteğe bağlı başlangıçta açılma `~/Library/LaunchAgents/app.yubiui.login.plist` ile yönetilir. Log dosyası oluşturulmaz.
- `PyInstaller` ile yerel `.app` ve DMG üretilir; imzalama/notarization ayrı kimlik bilgileri gerektirir.
- Yalnızca kullanılan QtCore/QtGui/QtWidgets Python bağları, macOS platform/stil eklentileri ve bunların `otool` ile hesaplanan Qt bağımlılıkları paketlenir. Qt WebEngine/PDF/QML/VirtualKeyboard gibi kullanılmayan modüller paket dışında kalır.
- `yubiui/core/notices.py`, üçüncü taraf metinlerini ve resmi Qt SBOM'larını `Resources/licenses` altında toplar. Sürüm değişince lisans dosyalarının gözden geçirilmesini zorunlu kılar. Uygulama menüsündeki **Üçüncü Taraf Lisansları…** aynı metni gösterir.
- Kapanış menüleri `request_quit` üzerinden worker tamamlanmasını asenkron bekler; `waitForDone` GUI thread'inde çağrılmaz. Zorunlu thread/cihaz iptali yoktur. Başlangıçta açma için `launchctl` de worker üzerinden yürütülür.

### OATH / Authenticator

- TOTP/HOTP listeleme ve kod üretme.
- QR görseli, `otpauth://` URI veya elle Base32 secret ile hesap ekleme.
- Arama, favori, yeniden adlandırma, silme.
- Hesap bazında kod üretiminde dokunma zorunluluğu; dokunma metadata'sı `calculate_all()` ile korunur. Kod üretimi global bekleme imleci yerine sayfa durumu ve buton metniyle gösterilir.
- Ana sayfada süresi dolmuş TOTP kopyalanmaz. HOTP'de `valid_to=0` geçerlidir ve kod 30 saniye sonra panodan temizlenir.
- OATH erişim parolası ayarlama/değiştirme/kaldırma.
- Erişim anahtarı yalnızca bellekte tutulur; cihaz çıkınca/değişince temizlenir.
- Favoriler, hesap ID'sinin SHA-256 özetiyle `QSettings` içinde saklanır; secret saklanmaz.

### Güvenlik denetimi

- Varsayılan PIV PIN/PUK/yönetim anahtarı uyarıları.
- PIV sertifika süresi ve PIN deneme hakkı kontrolleri.
- FIDO2 PIN, Always UV ve resident key durumu.
- OATH erişim parolası durumu.
- OpenPGP PIN denemeleri ve touch politikaları.
- Denetim PIN denemesi yapmaz ve cihaz yapılandırmasını değiştirmez.

### FIDO2 SSH

- `ed25519-sk` ve `ecdsa-sk`.
- Resident key ve her kullanımda PIN doğrulaması seçenekleri.
- Public key ve örnek `~/.ssh/config` çıktısı.
- Hedef private key veya `.pub` varsa işlem durur; üzerine yazılmaz.
- PIN, komut argümanına, ortam değişkenine veya askpass dosyasına yazılmaz. Geçici askpass script'i PIN'i yalnızca alt işleme aktarılan dosya tanıtıcısından okur.
- `ssh-keygen` öncesi ve sonrası yalnızca başlangıçtaki fingerprint'e sahip tek YubiKey'in takılı olduğu doğrulanır. Dosyalar hedef dizindeki geçici klasörde üretilir ve kontrol başarılıysa var olan dosyaları ezmeyen hard link ile hedefe aktarılır.
- OpenSSH authenticator'ı kendisi seçer; uygulamanın önceden açılmış cihazı `ssh-keygen`'e bağlayan bir kanalı yoktur. Üretim boyunca yalnızca seçili YubiKey takılı kalmalıdır. Kontroller arasında çıkarılıp farklı cihaz takılması ve post-check öncesi başlangıç cihazına dönülmesi bu kontrollerle dışlanamaz.
- Private key dosyası yalnızca donanım anahtarı referansıdır; YubiKey olmadan kullanılamaz.

### PIV

- Anahtar üretme ve self-signed sertifika.
- Sertifika içe/dışa aktarma; public key/slot eşleşmesi doğrulanır.
- CSR oluşturma; PIV PIN ile cihazda imzalama.
- PEM public key export ve OpenSSH public key gösterimi.
- Sertifika konusu, yayıncı, seri, geçerlilik, uzantılar, SHA-256 parmak izi ve slot politikaları.
- Süresi dolmuş/yakında dolacak sertifika uyarıları.
- AES-256 yönetim anahtarı rotasyonu ve isteğe bağlı dokunma. 32 bayt / 64 hexadecimal karakterlik güvenli rastgele üretim, göster/gizle ve 60 saniye sonra temizlenen parola yöneticisi kopyası desteklenir.
- `piv_recovery.py` rotasyon öncesi PIN/PUK ve AES-256 yönetim anahtarını cihazdan bağımsız üretir; dosyaya veya loglara yazmaz, gizli alanlar ve 60 saniyelik pano temizliği kullanır.
- Dolu slotları korumak için açık kullanıcı akışları.
- Anahtar üretiminden önce hem slot metadatası hem sertifika yokluğu doğrulanır; yalnızca belirli `FILE_NOT_FOUND`/`REFERENCE_DATA_NOT_FOUND` hataları boş slot kabul edilir. Sertifika aşaması başarısız olursa yalnızca bu işlemde üretilen anahtar/sertifika geri alınır; temizlik hatası açıkça raporlanır.

### OpenPGP

- SIG/DEC/AUT slotlarında anahtar üretme ve private key içe aktarma.
- RSA 2048/3072/4096, Curve25519, NIST P-256/P-384.
- PEM/DER/OpenSSH private key; şifreli anahtar parolası desteği.
- PEM SubjectPublicKeyInfo veya OpenSSH public key export.
- Slot bazlı touch ve imza PIN politikası.
- Kart sahibi ad/login/URL alanları.
- GnuPG ve `gpg-agent` SSH yapılandırma yardımı.

**Önemli:** OpenPGP public key export, ham PEM/OpenSSH public key'dir. İmzalı OpenPGP paketi için kullanıcıya `gpg --armor --export` yönlendirmesi gösterilir. Kart sahibi alanları, imzalı OpenPGP UID oluşturmaz.

### Gelişmiş yapılandırma

- USB/NFC üzerindeki uygulamaları açma/kapatma.
- Ekranda gösterilmeyen capability bitlerini korur.
- Her taşımada en az bir uygulamanın açık kalmasını zorunlu kılar.
- USB değişikliğinde cihazı yeniden başlatır.
- Yapılandırma kilitliyse 16 baytlık mevcut kilit kodunu ister.
- FIDO2 Always UV ve minimum PIN uzunluğu.
- Yönetim bağlantısı için CCID → FIDO → OTP fallback sırası.
- FIDO kapalıysa sayfa açılır; yalnızca FIDO politika grubu devre dışı olur.

## 4. Mimari ve kritik kurallar

### Cihaz nesnelerini GUI thread'ine taşıma

`yubikit` cihaz nesneleri PyO3 `unsendable` davranışına sahip. Cihaz nesnesini thread'ler arasında taşımak veya başka thread'de düşürmek çökme/hata üretebilir.

Bu nedenle:

- Bütün cihaz I/O'su tek thread'li `QThreadPool` üzerinden çalışır.
- Her işlemde cihaz worker içinde yeniden numaralandırılır.
- GUI'ye cihaz nesnesi değil, düz veri veya `ConnectedDevice(fingerprint, name)` döner.
- `with_device`, işlem başladığı cihazın fingerprint'ini yeniden kontrol eder. Ham `device.fingerprint` `reader_name`/HID yoludur ve aynı model cihazlarda aynı kalabilir. `device_fingerprint()` seri numarasından SHA-256 ile kimlik türetir; seri yoksa reader yolunu kullanır ve aynı kimliğe sahip birden fazla cihaz varsa işlemi reddeder. Monitör, SSH ve kurtarma profili aynı yardımcıyı kullanır; ham seri loglanmaz veya rapora eklenmez.

İlgili dosyalar:

- `yubiui/core/worker.py`
- `yubiui/core/monitor.py`
- `yubiui/core/ops.py`

Bu mimariyi değiştirmeden yeni cihaz işlemi ekleme.

### Worker ve sayfa yaşam döngüsü

`BasePage`:

- Placeholder/content geçişini yönetir.
- İçeriği `QScrollArea` içinde tutar; kısa pencerede buton çakışmasını önler.
- `run_op` sırasında yalnızca `self.content` içindeki butonları kilitler ve `_busy` ile çakışan işleri engeller. Geçici diyalog butonları işleme dahil edilmez; bekleme imleci `finally` ile geri alınır. `wait_cursor=False`, `on_finish` ve `on_error` ile OATH gibi uzun dokunma bekleyen işlemler sayfa içi durum gösterir.
- Cihaz çıkınca/değişince `reset_transient()` çağırır.
- İşlem sonunda fingerprint değiştiyse sonucu uygulamaz.

Yeni PIN/parola ile görülen veri mutlaka `reset_transient()` içinde temizlenmeli.

### macOS veri sınırları

- Menü çubuğu ayrı bir cihaz oturumu açmaz; `OathPage` durumu ve mevcut tek thread'li worker kullanılır.
- Yazma işlemi geçmişe eklenirken `run_op(..., history_action="…")` kullanılır. Etikete kullanıcı girdisi, hesap adı, dosya yolu veya secret ekleme. Hata metni geçmişe yazılmaz.
- Tanılama raporuna `serial`, `fingerprint`, credential/user metadata'sı, identity veya ham hata ekleme.
- Başlangıç ayarı testlerinde gerçek `launchctl` çalıştırma; `LoginItemManager` bağımsız yol ve runner kabul eder.
- Kurtarma profili `device_id` dışında yalnızca model/firmware, capability adları, OATH sayımı, PIV doluluğu ve FIDO2 PIN durumu içerir. Hesap adı, credential metadata'sı, public/private key veya seri numarası profile ekleme; `device_id` yalnızca aynı fiziksel cihazı reddetmek için bellekte kalır.

### OATH dokunma metadata'sı

Kurulu `yubikit==1.0.0b0` sürümünde `list_credentials()` dokunma alanını `None` döndürebilir; `calculate_all()` aynı credential için doğru `touch_required` değerini ve dokunmalı hesaplar için boş kod döndürür. `_snapshot`, credential nesnelerini `calculate_all()` sonucundan alır. `None` değerini kalıcı `False` sanma; kod üretirken `touch_required` alanını koru.

### ClientPin / CredentialManagement kalıbı

`ClientPin` context'i PIN token alırken oturumu tüketir. Doğru kalıp:

```python
with ClientPin(ctap) as client_pin:
    token = client_pin.get_pin_token(pin, PERMISSION_CREDENTIAL_MGMT)
    protocol = client_pin.protocol

mgmt = CredentialManagement(ctap, protocol, token)
```

Aksi durum `RuntimeError: Session has been consumed by ClientPin` üretir. Aynı consume-restore yaklaşımı FIDO2 `Config` için de kullanılır.

### Native credential sözlükleri

Native `CredentialManagement` dönüş anahtarları spec'ten kayabilir. RP ve credential ayrıştırması sabit CBOR anahtar numarasına değil, değer yapısına göre yapılır:

- `yubiui/ui/pages/fido.py` içinde `_find_rp` ve `_find_credential`.

Bu ayrıştırmayı sabit anahtar numaralarına döndürme.

### Qt notları

- `QStackedWidget`, içeriği minimum yüksekliğin altına sıkıştırabilir; sayfalardaki scroll yapısını koru.
- macOS'ta QSS butonlarında açık `border` ve `background` gerekli.
- `QMessageBox.exec()` tıklanan `StandardButton` değerini döndürür; sonucu `QDialog.DialogCode.Accepted` ile karşılaştırma. Ortak `confirm` yardımcısı `StandardButton.Ok` kullanır; gerçek Qt onay ve vazgeçme tıklamaları duman testinde doğrulanır.
- `palette()` rollerine güvenme; `theme.py` içindeki açık/koyu renkleri kullan.
- `resizeColumnsToContents()` ile stretch header modunu karıştırma.
- Sidebar öğelerinde 40 px yükseklik kullanılır; seçili satırın komşu metinle çakışmasını önler. Marka alanı `sidebarContainer` içindedir ve sabit genişliği 210 px'dir.
- Ana eylemlerde `QPushButton#primary` kullanılır; açık/koyu temaya uygun vurgu ve disabled görünümü `theme.py` tarafından sağlanır.
- Kenar çubuğunda `sidebarSection` ve `sidebarVersion` etiketleri bulunur. Authenticator kod hücreleri okunabilirlik için kalın, sistem mono yazı tipini kullanır.
- PIV sertifika tablosunda konu sütunu esnek, bitiş sütunu 120 px sabittir; dar pencerede tarih sütununun kırpılmasını önler.
- Kurtarma sihirbazında `ClassicStyle` kullanılır; `MacStyle` koyu temada gri panel ve watermark üretir. Son sayfada `NoCancelButtonOnLastPage` ile yalnızca bitirme düğmesi kalır. Plan metni `#recoveryPlan` üzerinden açık/koyu tema renklerini kullanır.

### Çok dilli arayüz

- Kaynak kullanıcı metinleri mevcut Türkçe biçimleriyle korunur; İngilizce `translations/yubiui_en.ts` kataloğu ve derlenmiş `yubiui/assets/translations/yubiui_en.qm` dosyası kullanılır. Yeni metinler `QCoreApplication.translate` ile işaretlenir; modül/sınıf sabitleri `QT_TRANSLATE_NOOP` ile ertelenir ve görüntülenirken çevrilir. `BasePage`, sayfa başlıklarını türetilmiş sınıf bağlamıyla çözer.
- `yubiui/core/i18n.py`, `system/en/tr` tercihini ve sistem localesini çözer; uygulama ve `qtbase` çevirilerini yükler. İngilizce dışındaki desteklenmeyen sistem dilleri İngilizceye düşer. Türkçe kaynak metinler doğrudan kullanılır.
- `packaging/update_translations.py`, `pyside6-lupdate` ile kaynakları günceller, boş/unfinished çeviri ve uyumsuz `{0}` yer tutucularını reddeder, ardından `pyside6-lrelease` ile `.qm` üretir. `build_macos.py` aynı aracı çağırır; `yubiui.spec` kataloğu pakete ekler.
- Dictionary/settings anahtarları, object name'ler, dosya adları, protokol değerleri ve test fixture'ları çevrilmez. Çeviri cümleleri `{0}` biçimi ve satır sonları korunarak tamamlanır; format `{3:X}` gibi belirteçler bozulmaz.
- İngilizce çalışma zamanı testi bütün sayfa başlıklarını, dinamik cihaz durumunu, FIDO sonucunu, OTP seçim dalını, hızlı TOTP'yi, sertifika sayı biçimini ve izole dil ayarı yazımını doğrular. Türkçe mevcut duman senaryoları korunur.

## 5. Dosya haritası

```text
README.md                       Açık kaynak giriş ve kullanım dokümanı
LICENSE / NOTICE                Proje lisansı ve üçüncü taraf envanteri
SECURITY.md                    Özel güvenlik bildirimi ve veri sınırları
CONTRIBUTING.md                Katkı ve doğrulama kuralları
CODE_OF_CONDUCT.md             Contributor Covenant davranış kuralları
CHANGELOG.md                   Sürüm değişiklikleri
RELEASING.md                   Elle, incelemeli release akışı
.editorconfig                  Editör biçimlendirme standardı
.github/                       CI, Dependabot, CODEOWNERS ve issue/PR şablonları
translations/yubiui_en.ts      Qt Linguist İngilizce kaynak kataloğu
yubiui/assets/translations/    Paketlenen derlenmiş QM katalogları
.gitignore                     Ortam, derleme ve secret dışlama kuralları
main.py                         Uygulama girişi, tema ve ikon
pyproject.toml / uv.lock        Bağımlılıklar
yubiui.spec                     PyInstaller `.app` tanımı
packaging/build_macos.py        `.app`, DMG ve isteğe bağlı imzalama/notarization
packaging/update_translations.py  Qt çeviri güncelleme, doğrulama ve QM üretimi
yubiui/core/notices.py     Paket lisansları ve resmi SBOM toplama
packaging/licenses/            Sabitlenmiş upstream lisans ve atıf metinleri
smoke_test.py                   Cihazsız/offscreen duman testi
screenshot.py                   Offscreen tasarım görüntüleri
debug_passkeys.py               PIN isteyen passkey tanı aracı
piv_recovery.py                Cihazsız PIN/PUK/AES-256 recovery değer üretici
apple_passwords_piv.py         Apple Passwords CSV içe aktarma yardımcısı
BACKLOG.md                      Kapsam dışı bırakılan macOS işleri
HANDOFF.md                      Bu devir dokümanı

yubiui/core/worker.py           Tek thread'li iş havuzu
yubiui/core/monitor.py          1.5 saniyelik cihaz yoklama
yubiui/core/ops.py              Fingerprint korumalı cihaz erişimi
yubiui/core/audit.py            Salt-okunur güvenlik denetimi
yubiui/core/ssh.py              FIDO2 OpenSSH üretimi
yubiui/core/clipboard.py        Süreli ve değişiklik kontrollü pano temizliği
yubiui/core/history.py          Sınırlı, secret içermeyen işlem geçmişi
yubiui/core/diagnostics.py      Kimliksiz sistem ve cihaz tanılama raporu
yubiui/core/login_item.py       macOS LaunchAgent yönetimi
yubiui/core/recovery.py         Salt okunur kurtarma profili ve plan metni
yubiui/core/i18n.py             Dil tercihi ve Qt translator yükleme

yubiui/ui/theme.py              Açık/koyu tema
yubiui/ui/widgets.py            Ortak diyaloglar ve widget'lar
yubiui/ui/main_window.py        Sidebar, menüler ve sayfa gezinmesi
yubiui/ui/menu_bar.py           Menü çubuğu cihaz durumu ve hızlı TOTP
yubiui/ui/recovery.py            İki cihazlı kurtarma sihirbazı
yubiui/ui/quick_totp.py          Hızlı TOTP paleti
yubiui/ui/history.py            İşlem geçmişi diyaloğu
yubiui/ui/pages/base.py         Ortak sayfa ve worker yaşam döngüsü
yubiui/ui/pages/dashboard.py    Genel bakış
yubiui/ui/pages/security.py     Güvenlik denetimi UI
yubiui/ui/pages/oath.py         OATH/Authenticator
yubiui/ui/pages/piv.py          PIV ve PIV SSH
yubiui/ui/pages/otp.py          Fiziksel OTP slotları
yubiui/ui/pages/fido.py         FIDO2, passkey ve FIDO2 SSH
yubiui/ui/pages/openpgp.py      OpenPGP
yubiui/ui/pages/advanced.py     USB/NFC ve FIDO2 politikaları
```

Projenin `https://github.com/DKarakis/yubiUI` adresinde private uzak deposu bulunur. Açık kaynak kapsamı yalnızca macOS masaüstü uygulamasıdır; yerel companion çalışmaları yayın geçmişine eklenmez.

## 6. Doğrulama durumu

Son doğrulama: 2026-12-11.

Başarıyla çalıştırıldı:

- `uv lock --check`
- `ruff check .` ve `ruff format --check .`
- `actionlint` ile GitHub Actions workflow doğrulaması
- 79 dosyalık, iOS içermeyen kaynak arşivini temiz dizine açarak `uv sync --frozen`, Ruff, `actionlint`, katalog aynılığı, `compileall` ve duman testlerini geçme
- `packaging/update_translations.py` ile katalog yenileme ve 772 tamamlanmış çeviri
- Tüm uygulama modüllerinin `compileall` kontrolü
- `smoke_test.py`
  - sayfa geçişleri
  - cihaz durum görünümü
  - passkey ve OATH geçici veri temizliği
  - denetimden ilgili sayfaya gezinme
  - gerçek `PwStatus` nesnesiyle OpenPGP durum görünümü regresyonu
  - PIV yönetim anahtarı gösterme, güvenli kopyalama ve eski kopyayı temizleme
  - Ortak onay diyaloğunda gerçek Qt OK/Cancel tıklamaları ve `StandardButton` sonuç eşlemesi
  - 772 İngilizce bağlamda dolu çeviri, yer tutucu eşleşmesi, İngilizce ana pencere ve tüm sayfa başlıkları
  - Dinamik cihaz durumu, FIDO sonucu, OTP seçimi, hızlı TOTP, sertifika sayı biçimi ve izole dil ayarı yazımı
  - FIDO2 PIN yokken `ClientPin` açılmaması ve deneme sayısının `—` gösterilmesi
  - `calculate_all()` üzerinden OATH dokunma metadata'sı
  - OATH dokunma mesajı ve global imleç olmadan bekleme
  - silinen diyalog düğmeleri ve worker/imleç yaşam döngüsü
  - süresi dolan kodun panodan temizlenmesi
  - sınırlı işlem geçmişi ve kimliksiz çevrimdışı tanılama
  - izole LaunchAgent oluşturma/kaldırma
  - menü çubuğu durumu ve örnek TOTP ile hızlı kopyalama
- macOS HID izin diyaloğu, yanlış hata sınıflandırması koruması ve kullanıcı onaylı ayar bağlantısı
- PIV anahtar/sertifika yokluğu kombinasyonları, bilinmeyen APDU hataları ve yarım üretim geri alma/temizlik hatası
- SSH FD yazma hatasında iki FD'nin de kapanması, cihaz değişimi, var olan dosyayı koruma ve yayınlama/temizlik hatası raporu
- Süresi dolmuş TOTP kopyalama reddi ve HOTP `valid_to=0` davranışı
- Gerçek, geçici QR görselinden `otpauth://` çözümleme
- SSH komut oluşturma ve OpenPGP anahtar attribute yardımcıları
- Açık/koyu tema ve uzun sayfa yerleşimlerinin cihaz verisi yüklendikten sonra görsel kontrolü; PIV bitiş sütunu dahil
- Asenkron worker kapanışı, zaman aşımı ve `launchctl` hata geri alma; GUI thread'inde `waitForDone` çağrılmaması
- Paket lisansları, uygulama içi lisans görüntüleyici, resmi Qt SBOM'ları ve hedefsiz sembolik bağ reddi
- Kurtarma profili, OATH kilidi, PIV doluluk türleri, aynı cihaz reddi, bayat sonuç eleme ve iki cihazla plan üretimi; sihirbaz kapanınca geçici verilerin temizlenmesi
- Aynı reader adına sahip iki sahte cihazın seri numarasından ayrıştırılması, monitörde cihaz değişiminin algılanması ve seri numarası yokken belirsiz eşleşmenin reddedilmesi
- PIV recovery PIN/PUK biçimi, farklılığı, 32 bayt yönetim anahtarı, 24 bayt değerin reddi, alanları gizleme ve kopyalama sonrası pano temizliği
- Apple Passwords CSV başlığı, üç kayıt, `0600` izin, BOM'suz UTF-8/CRLF, mevcut dosyayı ezmeme ve içe aktarma sonrası geçici dosya/klasör temizliği

**Canlı cihazda doğrulandı — YubiKey 5C NFC, firmware 5.8.0:**

- Sekiz sayfanın salt-okunur cihaz fonksiyonları başarıyla tamamlandı.
- Geçici offscreen betikle bütün sayfalar gerçek cihaz verisiyle yenilendi; 8/8 arayüz kontrolü ve Mac menüleri geçti.
- Geçici depolama kullanılan entegrasyon testinde başarılı/başarısız işlem geçmişi, ham hatanın kaydedilmemesi, arayüzden canlı JSON tanılama dışa aktarma ve başlangıç menüsü geri çağrıları geçti.
- OpenPGP gösterimindeki `PwStatus.pin_policy` hatası `pin_policy_user` olarak düzeltildi ve canlı cihazda doğrulandı.
- Denetim; varsayılan PIV PIN/PUK/yönetim anahtarı risklerini, ayarlı FIDO2 PIN'ini ve diğer cihaz durumlarını başarıyla okudu.
- Kullanıcı PIN'iyle FIDO2 passkey listeleme kullanıcı tarafından doğrulandı.
- Fiziksel çıkar/tak sırasında passkey geçici verisinin temizlenmesi ve cihazın yeniden algılanması kullanıcı tarafından doğrulandı.
- Gerçek, dokunma gerektirmeyen TOTP hesabıyla kod üretimi, `⌘K` paleti ve menü çubuğu eyleminden kopyalama ve süre sonunda pano temizliği doğrulandı.
- PIV anahtar + sertifika doluluk kontrolü dört slotta salt okunur doğrulandı; sertifika-only, APDU hataları ve yarım üretim geri alma yolları sahte oturumlarla test edildi.
- Developer ID imzalı `dist/yubiUI.app` içinde gerçek OTP firmware/slot durumu ve FIDO2 cihaz bilgileri okundu. Eski ad-hoc Girdi İzleme kaydı yalnızca yubiUI için sıfırlanıp yeni imzaya izin verildi; cihaza yazma yapılmadı.
- Son `dist/yubiUI-0.1.0.dmg` için doğrudan `hdiutil verify` başarılı oldu. Önceki derlemedeki geçici `Resource temporarily unavailable` aracı hatası son doğrulamada tekrarlanmadı.
- Aynı Developer ID ile yeniden derlenen paketin designated requirement'ı değişmedi. TCC reset yapılmadan gerçek OTP `5.8.0` sürümü ve FIDO2 `PIN durumu: Ayarlı` bilgisi yeni süreçte okundu.
- Yeni pakette yalnızca QtCore/QtDBus/QtGui/QtWidgets framework'leri ile macOS platform/stil eklentileri bulunuyor. Bütün sembolik bağlar ve imza doğrulandı; lisans penceresi gerçek pakette görsel olarak kontrol edildi.
- Kurtarma profili gerçek YubiKey 5C NFC üzerinde salt okunur doğrulandı: firmware 5.8.0, bir OATH hesabı, boş PIV slotları ve ayarlı FIDO2 PIN. Çıktıya hesap adı veya seri numarası yazılmadı. Sihirbazın iki tema ve dar pencere görünümü sahte iki cihazla kontrol edildi. İmzalı pakette kaynak cihaz kullanıcı düğmesiyle okundu ve İleri düğmesinin etkinleştiği doğrulandı.
- İki gerçek, aynı model ve firmware'e sahip YubiKey ile kurtarma sihirbazı uçtan uca tamamlandı. Ham reader adı iki cihazda da aynı olduğundan seri numarasından türetilen kimlik kullanıldı; iki farklı profil doğru ayrıştı ve kurtarma planı görsel olarak doğrulandı. Cihazlara yazma yapılmadı.
- İkinci test cihazında geçici dokunmalı TOTP hesabı eklendi; cihazdan üretilen kod bağımsız HMAC-SHA1 hesabıyla eşleşti ve yalnızca test hesabı silinerek OATH hesap sayısı sıfırlandı. Secret veya kod loglanmadı. İlk deneme dokunma penceresi kaçırılınca APDU hatası aldı; kullanıcı hazırken yapılan ikinci deneme başarılı oldu.
- İkinci cihazın boş 9A slotunda Ed25519 anahtar, self-signed sertifika ve CSR üretildi. Public key eşleşmesi, sertifika imzası, CSR imzası ve `openssl req -noout -verify` kontrolü geçti. Yalnızca testte üretilen anahtar/sertifika silindi; slot boş ve PIV PIN/PUK/yönetim anahtarının varsayılan durumda kaldığı doğrulandı.
- İkinci test cihazında PIV PIN/PUK ve AES-256 yönetim anahtarı rotasyonu tamamlandı. Yeni PIN `verify_pin`, yeni 32 bayt yönetim anahtarı `authenticate` ile cihazda doğrulandı; PUK için yalnızca `default_value=False` metadata'sı doğrulandı ve PUK ile kilit açma/yeniden yazma denenmedi. PIN/PUK deneme hakları 3/3, dört PIV slotu boş, OATH hesap sayısı sıfır ve FIDO2 PIN kapalı kaldı. Secret değerler loglanmadı. Yönetim anahtarı işlemi imzalı pakette başarıyla geçmişe yazıldı; önceki sessiz iptalin nedeni `QMessageBox.exec()` sonucunun `QDialog.DialogCode.Accepted` yerine `StandardButton.Ok` ile karşılaştırılması gerekmesiydi.
- FIDO2 PIN kapalı ikinci test cihazında bütün sayfaların gerçek cihaz verisiyle İngilizce/Türkçe ve açık/koyu tema ekran görüntüleri alındı; `PinNotSet` diyaloğunun offscreen akışı bloklaması, PIN yokken `ClientPin` açmama düzeltmesiyle giderildi. İmzalı `dist/yubiUI.app` gerçek pencerede `YUBIUI_LANGUAGE=en` ile açıldı; Overview başlığı, menüler ve cihaz bilgileri İngilizce görsel olarak doğrulandı. Ekran görüntüleri seri numarası içerdiğinden yayınlanmadı ve temizlikte silindi.
- Paket yerel Developer ID ile imzalı, ancak notarize edilmedi; Apple'a notarization yüklemesi yapılmadı.

**Hâlâ doğrulanmayan okuma/manuel akışlar:**

- GitHub-hosted Ubuntu/macOS CI işlerinin ilk gerçek çalıştırması; workflow `actionlint` ile ve eşdeğer komutlar yerel macOS'ta geçti, ancak push/public depo çalıştırması henüz yapılmadı.
- Gerçek LaunchAgent açma/kapama ve oturumu yeniden açarak başlangıç davranışı; testler sahte runner kullandı.
- Notarize paket; `NOTARY_PROFILE` kimlik bilgileri ve kullanıcının Apple'a yükleme için ayrı açık onayı gerekir.
- OpenPGP kullanıcı anahtarlarıyla gerçek kullanım; PIV CA tarafından verilmiş sertifika ve gerçek servis doğrulaması. Self-signed test sertifikası ve CSR ikinci cihazda doğrulandı.

**Hâlâ canlı test edilmeyen yazma işlemleri:**

- OATH erişim parolası, hesap yeniden adlandırma ve HOTP işlemleri
- OTP slot yapılandırma/silme/takas
- FIDO2 SSH anahtarı üretimi
- FIDO2 PIN değiştirme, passkey silme ve reset
- FIDO2 Always UV / minimum PIN yazma
- PIV sertifika içe aktarma ve gerçek servis doğrulaması
- OpenPGP anahtar üretme/içe aktarma/silme, touch ve PIN işlemleri
- USB/NFC capability değişiklikleri

Bunları kullanıcının tek ve gerçek cihazında otomatik test olarak çalıştırma.

## 7. Devralan kişinin ilk yapması gerekenler

Genel salt-okunur/arayüz doğrulaması ve ikinci test cihazında PIV kimlik rotasyonu tamamlandı. Sıradaki adımlar:

1. Diğer yazma testlerini yalnızca kullanıcının açık onayı ve test amaçlı YubiKey ile yap.
2. Her yazma testinden önce hesap erişimi ve recovery yöntemi bulunduğunu doğrula.

Önerilen yazma testleri:

- OATH'te geçici bir TOTP hesabı ekle; kodu başka authenticator ile karşılaştır, sonra hesabı sil.
- FIDO2 SSH'i geçici dosya yoluna üret; public key biçimini ve test sunucusunda kimlik doğrulamasını kontrol et.
- PIV CSR için `openssl req -in request.pem -noout -verify -text` çalıştır.
- OpenPGP test anahtarında `gpg --card-status` ve touch davranışını doğrula.
- USB/NFC değişikliklerini en son ve geri alma yolu bilinerek test et.

## 8. Güvenlik sınırları

- Cihazda üretilen private key'ler ve passkey'ler dışa aktarılamaz.
- “Yedekleme” yerine servislere ikinci güvenlik anahtarı kaydetme yönlendirmesi yapılmalı.
- PIN, PUK, admin PIN, OATH secret/parolası, PIV yönetim anahtarı ve private key loglanmamalı.
- `debug_passkeys.py` kullanıcı PIN'i ister ve hesap metadata'sı yazdırır; çıktıyı paylaşırken hassas bilgi olarak ele al.
- Yeni yazma işlemlerinde fingerprint kontrolü ve açık kullanıcı onayı korunmalı.
- Yıkıcı işlemlerde varsayılan buton iptal olmalı; mevcut `confirm` / `confirm_keyword` yardımcıları kullanılmalı.
- CI donanımsız ve read-only kalmalı; gerçek cihaz, imzalama, notarization, release veya depo görünürlüğü değişikliği otomatik iş akışına eklenmemeli. Action'lar tam SHA ile sabitlenir ve Dependabot PR'ları incelemeden birleştirilmez.
- Çeviri kataloglarına secret, gerçek hesap/cihaz metadata'sı veya kişisel yol eklenmemeli; dictionary/settings anahtarları çevrilmemeli ve yer tutucular iki dilde eşleşmeli.

## 9. Sonraki kapsam

Menü çubuğu/hızlı TOTP, secret içermeyen işlem geçmişi, kimliksiz tanılama, pano temizliği, başlangıçta açılma, iki dilli arayüz ve imzasız `.app`/DMG üretimi tamamlandı. İngilizce kod açıklamaları, Ruff, Ubuntu/macOS CI, Dependabot, CODEOWNERS, issue/PR şablonları, Contributor Covenant ve release rehberi eklendi.

Açık kalan macOS dağıtım işi yerel Developer ID imzalı paketin notarization ile genel dağıtıma hazırlanması ve masaüstü-only geçmişin kullanıcı onayıyla public depoda yayınlanmasıdır. Komut ve kimlik bilgisi gereksinimleri `BACKLOG.md`, `RELEASING.md` ile `packaging/build_macos.py` içinde belgelenmiştir; Apple'a yükleme ve public görünürlük ayrı açık onay gerektirir.

`yubikit` beta sürümünü yükseltmeden önce OATH, PIV CSR, OpenPGP ve ClientPin API'lerini kurulu sürüm üzerinden yeniden doğrula; mevcut kod `1.0.0b0` davranışına göre yazıldı.
