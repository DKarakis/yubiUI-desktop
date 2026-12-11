# macOS kalan işler

2026-12-11 itibarıyla tamamlananlar:

- Menü çubuğunda cihaz durumu ve hızlı TOTP erişimi, favoriler, `⌘K` paleti ve süreli pano temizliği.
- Secret, hesap adı ve ham hata içermeyen işlem geçmişi; kimliksiz JSON tanılama.
- Cihaz değişimi ve yenileme hatasında bayat OTP/Advanced/PIV durumuyla yazmayı engelleme.
- PIV anahtar/sertifika doluluk kontrolü ve yalnızca yeni üretilen anahtar/sertifikayı geri alan hata temizliği.
- FIDO2 SSH için seçili cihaz kontrolleri, güvenli dosya yayınlama ve PIN'i askpass dosya tanıtıcısıyla aktarma.
- Reddedilen macOS USB HID erişiminde Girdi İzleme açıklaması ve kullanıcı onaylı ayar bağlantısı.
- Kapanış ve `launchctl` işlemlerinde GUI thread'ini bloklamayan asenkron akış.
- Kullanılmayan Qt modüllerini ve eklentilerini bağımlılık zincirine göre paket dışında bırakma.
- Qt/PySide6, yubikit Python/native, cryptography native ve diğer bağımlılıkların lisans metinlerini ve Qt SBOM'larını pakete ekleme; uygulama içi lisans görüntüleyici.
- yubikit macOS wheel'inin CI artifact'ıyla aynı SHA-256 değerini taşıdığını doğrulama ve native lisans envanterini eşleşen kaynak revizyonundan üretme.
- Açık kaynak kapsamını yalnızca masaüstü uygulamasıyla sınırlama; yerel companion dosyalarını git takibinden çıkarma.
- Aynı Developer ID ile yeniden derlemede imza gereksinimini koruma; TCC sıfırlamadan OTP 5.8.0 ve FIDO2 PIN durumunu canlı okuma.
- İmzalı DMG için `hdiutil verify` ve paket içindeki sembolik bağlantı/lisans kontrollerini geçme.
- İki YubiKey'i sırayla tanıyan salt okunur kurtarma sihirbazı; model/firmware, uygulama, OATH sayımı, PIV doluluğu ve FIDO2 PIN durumu karşılaştırması. Hesap adı, seri numarası veya secret içermeyen, bellek içi kurtarma planı.
- Aynı reader/HID yoluna sahip iki cihazın yanlışlıkla aynı kabul edilmesini önleme: seri numarasından türetilmiş ortak fingerprint ve seri yoksa belirsiz eşleşmeyi reddetme. İki gerçek cihazla sihirbazın uçtan uca karşılaştırması ve kurtarma planı doğrulandı.
- İkinci cihazda geçici dokunmalı TOTP hesabı ekleme, bağımsız HMAC-SHA1 ile kod doğrulama, yalnızca test hesabını silme ve OATH sayısını sıfırlama. Secret veya kod loglanmadı.
- Cihazdan bağımsız `piv_recovery.py` ile rastgele 8 haneli PIN/PUK ve 32 bayt / 64 hexadecimal karakterlik AES-256 yönetim anahtarı üretme; değerleri dosyaya/loga yazmadan gizli alanda gösterme ve 60 saniyelik pano temizliği.
- `apple_passwords_piv.py` ile gizli girişten üç recovery kaydı için resmi Apple Passwords CSV biçimi üretme; `0600` geçici dosya, Finder'da seçim ve içe aktarma sonrası dosya temizliği.
- İkinci cihazın boş 9A slotunda Ed25519 anahtar, self-signed sertifika ve CSR üretme; public key ve imzaları bağımsız ve OpenSSL ile doğrulama. Test anahtarı/sertifikası silindi, slot boş doğrulandı ve PIV PIN/PUK/yönetim anahtarının değişmediği teyit edildi.
- `QMessageBox` onay sonucunun yanlış diyalog koduyla karşılaştırılması nedeniyle onaylanan işlemlerin sessizce iptal edilmesi düzeltildi; gerçek Qt onay/vazgeçme tıklamaları regresyon testine eklendi ve imzalı paket yenilendi.
- İkinci test cihazında PIV PIN/PUK ve AES-256 yönetim anahtarı rotasyonu tamamlandı. Yeni PIN ve yönetim anahtarı cihazda doğrulandı; PUK'un özel olduğu metadata ile teyit edildi, PIN/PUK deneme hakları 3/3 kaldı, dört PIV slotu boş, OATH hesap sayısı sıfır ve FIDO2 PIN kapalı doğrulandı. Secret değerler loglanmadı.
- Türkçe/İngilizce arayüz, sistem dili algılama, kalıcı dil menüsü ve `YUBIUI_LANGUAGE` geliştirme baypası. Qt Linguist `.ts`/`.qm` akışı, 772 çevrilmiş bağlam, eksik çeviri/yer tutucu doğrulaması ve İngilizce çalışma zamanı regresyonları.
- Fonksiyon/değişken adları, docstring ve comment bloklarında İngilizce standardizasyon; Ruff format/lint ve EditorConfig.
- Ubuntu/macOS donanımsız CI, imzasız macOS paket doğrulaması, tam SHA ile sabitlenmiş GitHub action'ları, Dependabot, CODEOWNERS, issue/PR şablonları, Contributor Covenant, CHANGELOG ve release rehberi.
- FIDO2 PIN ayarlı değilken `ClientPin` açmadan cihaz bilgisi gösterme ve deneme sayısını `—` olarak işaretleme; offscreen ekran görüntüsü akışındaki `PinNotSet` modal diyaloğunu önleme.
- İki dilde açık/koyu tema görsel kontrolleri ve imzalı pakette gerçek İngilizce pencere doğrulaması.
- 79 dosyalık masaüstü-only kaynak arşivinden temiz `uv sync --frozen`; Ruff, `actionlint`, çeviri güncelliği/aynılığı, `compileall` ve iki dilli duman testleri.

Yayın için kullanıcı kararı gerekenler:

- Yerel masaüstü geçmişini GitHub'a force-push etme ve private depoyu public yapma. Force-push/public görünürlük için ayrı onay gerekir.
- GitHub güvenlik bildirimi ve branch koruma ayarlarını yayın sırasında gözden geçirme; ilk CI çalıştırmasının Ubuntu/macOS işlerini yeşil doğrulama.
- Genel ikili dağıtım için `NOTARY_PROFILE` sağlama ve Apple'a notarization yüklemesine ayrı açık onay verme. Yerel Developer ID imzalama için onay vardır; Apple'a yükleme yapılmaz.

Kullanıcı ortamında manuel doğrulama:

- Gerçek LaunchAgent açma/kapama ve kullanıcı oturumunu yeniden açarak başlangıç davranışı. Otomatik testler izole dizin ve sahte runner kullanır; gerçek başlangıç tercihi değiştirilmez.

Ayrı test YubiKey'i ve recovery gerektirenler:

- OATH erişim parolası, hesap yeniden adlandırma ve HOTP akışları; OTP slot yapılandırma/silme/takas; FIDO2 SSH, PIN/passkey/reset/politika işlemleri; OpenPGP ve USB/NFC capability yazmaları. Orijinal cihazda otomatik yazma testi yapılmaz.
- FIDO2 SSH anahtarının geçici dosyaya üretilmesi ve test sunucusunda kimlik doğrulaması.
- Dolu PIV sertifika ve OpenPGP kullanıcı anahtarı detayları ve kullanım davranışları.

Güvenlik sınırı: Cihazda üretilen private key'ler ve passkey'ler dışa aktarılamaz. Yedekleme yönlendirmeleri ikinci bir güvenlik anahtarını servis hesabına kaydetmeyi önermelidir.
