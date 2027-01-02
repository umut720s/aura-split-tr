# AURA Split TR · 0.1.2-rc.1 için test notları

30 Aralık 2026 · **Yalnızca izole deneme. Genel yayın bekliyor.**

Bu sürüm adı yerel test paketine aittir. GitHub'da yayımlanan bir sürümü veya imzalanmış bir paketi ifade etmez. Mevcut sürüm ve eski indirmeler için [Releases](https://github.com/umut720s/aura-split-tr/releases) sayfasına bakın.

## Trafik nasıl ele alınıyor?

| TUN'a ulaşan trafik | Tünel kipi | Engelleme kipi |
|---|---|---|
| Discord uygulaması, eşleşen adlar veya özel tarayıcı | WireGuard | Ret |
| Sahibi belirlenemeyen ve genel bir hedefe giden TCP/UDP | WireGuard | Ret |
| Korunan ya da sahibi bilinmeyen akışın özel ağ, CGNAT veya IPv6 ULA hedefine bağlantısı | Ret | Ret |
| Tanınan ilgisiz programın normal bağlantısı | Doğrudan | Doğrudan |
| Yakalanan ve koruma kuralına uyan DNS sorgusu | Tünel içi çözümleyici | Ret |
| Tanınan ilgisiz sorgu, sağlayıcı uç noktasının ilk çözümlemesi | Yerel çözümleyici | Yerel çözümleyici |

DNS yakalama hedef adres denetiminden önce yapılır. IPv6 kullanılamadığında bazı AAAA sorguları boş yanıt alır. Windows'un TUN'a göndermediği paketler bu tablodan sonuç çıkarılabilecek trafiğin dışındadır. Hizmet durmuşken engelleme kipi çalışmaz. O durumda yalnızca daha önce kaydedilen programların kalıcı WFP kuralları devrede kalabilir.

**WSL2 ve yerel ağ etkisi.** 30 Aralık'ta eski derlemeyle NAT kipinde ölçülen 200 WSL2 bağlantısının tamamında Windows süreç sahibi bulunamadı. Bu adayda aynı durum oluşursa TUN'a ulaşan genel hedefler VPN'e gider, özel adresler engellenebilir. Ağ yazıcısı, NAS veya paylaşılan bağlantı etkilenebilir. Normal Windows kullanımında önceki 310 örnekte bu durum görülmedi. Örnekler yeni derlemenin canlı testi değildir.

## İsteğe bağlı özel Firefox denemesi

Bu seçenekte bir Firefox kurulumundaki **tüm sekmeler** etkilenir. Günlük tarayıcıyı taşımayın. AURA Firefox kurmaz, açmaz ve olağan profilleri değiştirmez.

1. Geri döndürülebilir, temiz bir Windows test makinesi kullanın. Gerçek kullanıcı profillerini veya VPN anahtarlarını kopyalamayın.
2. Yöneticinin denetiminde ayrı bir Firefox kurulumu için `%ProgramFiles%\AuraSplitTR-Browser\firefox.exe` yolunu kullanın. Tarayıcıyı ilk kurulum sonunda açmayın. Yalnızca sürücü harfini izleyen standart `Program Files` kökü desteklenir. Alt klasörlerdeki çalıştırılabilir dosyalar kapsam dışıdır.
3. [Kilitli Firefox ayarlarını](../internal/browser/policies.json) bu özel kurulumdaki `distribution\policies.json` konumuna yerleştirin. Bir kurumsal ayar varsa üzerine yazmayın. Şablon Cloudflare DoH kullanır, DNS geri dönüşünü ve vekil sunucuyu kapatmayı ister. Bunu kabul etmiyorsanız bu kurulumu kullanmayın. Boşluklar dışında düzenlenmiş dosyalar kabul edilmez. [Firefox DoH ilkeleri](https://mozilla.github.io/enterprise-admin-reference/reference/policies/dnsoverhttps/)
4. Ana dizinin, EXE dosyalarının ve politika dosyasının sahibini ve yazma haklarını denetleyin. Yalnız SYSTEM, Administrators veya TrustedInstaller değiştirebilmelidir. `Program Files` altında yönetici olarak oluşturulan bir klasörün varsayılan izinleri buna uyar. Bağlantı ve yeniden ayrıştırma noktaları kabul edilmez. Kök dizinde en çok 512 öğe ve 64 EXE desteklenir. AURA, makine ve yüklü kullanıcı kayıtlarındaki Firefox ilkeleriyle çakışma bulursa hazır durumu vermez. Bu durumda yalnız özel tarayıcı izinsiz kalır, Discord tüneli çalışmayı sürdürür.
5. Uygulamaları kapalı tutarak hizmeti başlatın. Yönetici olarak `aurasplit.exe status` çıktısında güncel `PROTECTION_READY` ve `dedicated-browser` kapsamını doğrulayın. Eksik kayıtta tarayıcıyı açmayın. Discord süreçlerini kapatma onayı tarayıcıyı kapsamaz.
6. Olağan Firefox'u kapatıp özel kurulumu bağımsız bir test profiliyle kullanın. İşlemin gerçekten bu yoldan başladığını ve `about:policies` içinde DNS ve proxy ayarlarının hatasız, etkin olduğunu ayrıca doğrulayın. Dosya denetimi, tarayıcının ayarları uyguladığını kanıtlamaz.
7. Her güncellemeden sonra denetimleri tekrarlayın. AURA kaldırıldığında bağımsız Firefox kurulumu ve politikası kalır. Test makinesini kontrol noktasına döndürün.

Özel tarayıcı için kalıcı loopback istisnası verilmez. Programın tünel izni güncel güven denetimine bağlıdır. Sıradan bir tarayıcının farklı profilleri aynı uygulama kimliğini paylaşabilir. Diğer tarayıcılarda ad eşlemesiyle tam izolasyon sağlanamaz.

## Doğrulananlar ve sınırlar

- Aynı TCP/UDP ve DNS testlerinin üçü önceki kaynakta beklenen yönlendirmeyi sağlamadı. Adayda üçü de geçti. Paket yakalamalı saha testi ayrıca gereklidir.
- Yerel WireGuard testinde iki geçici kullanıcı alanı eşi, iç IPv4 ve IPv6 adresleriyle TCP ve UDP verisini iletti. Kayıp sırasında istekler zaman aşımına uğradı, ardından tekrar çalıştı. Dış IPv4 loopback datagramlarında açık test işareti bulunmadı. Bu test Windows TUN arayüzünü ve süreç sınıflandırmasını kullanmaz.
- WFP kapsam denetimi yerel uygulama kimliğini, katmanları, alt katmanı, koşulları, ağırlığı ve arayüzü kontrol eder. Kısa süreli dosya kaybında mevcut engeller en az üç dakika tutulur. Kuralın ilk kez görülen bir programa zamanında uygulanacağı henüz gösterilmedi.
- MSI kaldırma sırasında hizmet devre dışı bırakılamazsa veya durmazsa kurallar silinmez. Geri alma işleminde kayıtlı yolların kapsamı yeniden okunur. Bu hata yolları gerçek kurulumda ayrıca sınanmalıdır.
- Kaynak ve modül taramasında bilinen açık bulunmaması, yeni veya ölçülmemiş açıkları dışlamaz. İmzasız yerel paket GitHub derleme kanıtı taşımaz.

## Genel yayın için kalan kanıtlar

1. [CI](https://github.com/umut720s/aura-split-tr/actions/workflows/ci.yml) içinde adayın son commit'ine ait iki Windows işini inceleyin. Test aracı gerçek WFP ile geçici süreçleri ve yerel TCP/UDP alıcılarını kullanır. Kurulum, onarım ve kaldırma denemesi profilsizdir. Bunlar fiziksel çıkışı ölçmez.
2. [L1–L14 matrisi](audits/network_leak_matrix.md) için ayrı bir test makinesinde tüm fiziksel çıkışları, TUN'u ve bağımsız alıcıyı eş zamanlı izleyin. Önce bilinen doğrudan çıkışı yakalayıp algılayıcının çalıştığını doğrulayın. Aynı koşuda tünel ve ilgisiz uygulama kontrolleri gerekir. Kayıp, eksik kayıt ve belirsiz sahiplik sonuçları açık bırakır.
3. Discord'u etkinleştirmeden önce açık TCP ve ses trafiğiyle, ilk bağlantı yapan yeni bir sürümle ve güncellemeyle sınayın. Tünel, hizmet ve ağ kesintisi, yeniden başlatma, uyku dönüşü, IPv6 ve iki adaptör geçişinde tekrar edin.
4. Sistem DNS'i, sıradan ve özel tarayıcı, UDP/QUIC, şifreli DNS ve başkasına devredilen sorguları ayrı inceleyin. Hizmet durmuşken Windows DNS istemcisi adları dışarı gönderebilir. AURA bu sürümde makine genelinde NRPT yazmaz.
5. Kurulu profil ile yükseltme, hatalı kaldırma, geri alma ve kurtarmayı doğrulayın. [Yayın hazırlığı planı](audits/security_remediation_plan.md) kapanmadan izolasyon güvencesi vermeyin. Ham kayıtları, gerçek profilleri ve anahtarları paylaşmayın.
