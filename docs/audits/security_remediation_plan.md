# AURA Split TR — güvenlik iyileştirme ve kamu beta kapısı

Tarih: 2026-11-26. İncelenen HEAD: `b5df99b`. Agent 6. **Plan; hiçbir değişiklik veya test uygulanmadı.** Bulgular, kanıt ve eski ajan ID eşlemesi `network_isolation_audit.md` içindedir. L1–L14 tanımları `network_leak_matrix.md` dosyasından alınmıştır; aşağıdaki ek varyantlar aynı L'nin kapsamını genişletir.

## Yönetici özeti

**Mevcut genel izolasyon hedefi için kamu beta kapısı KAPALI.** Servis yokken browser/DNS çıkışı ve koruma öncesi açık desktop bağlantısı kayıtlı negatif sonuçlardır. Kalıcı WFP envanteri çalışan engine'in sınıflandırma kapsamından dardır. Process lookup hatasında engine adına direct çıkış kod yolu vardır; gerçek Discord tetiklenmesi ölçülmemiştir. Sadece doküman düzeltmek, watcher'ı hızlandırmak veya probe'un VERIFIED olması bu açıkları kapatmaz.

Öncelik kesin olarak **Security → Stability → Performance → UX**. Önce enforce edilebilir trafik sınırı ve doğru kanıt altyapısı; sonra recovery/uyumluluk; ardından ölçümle gerekli görülen performans ve arayüz işleri. Her maddede kod doğrulaması ile gerçek ağ kabulü ayrıdır. Tüm maddeler şu anda AÇIK; önerilen çözümün ağ sonucu NOT TESTED.

## Kapsam ve yöntem

Bu plan dört ürün sınıfını ayrı kapatır: desktop, kök Update.exe, installer/launcher/helpers ve browser; her birinin DNS yolu ayrıca kapanır. Windows 11 IPv4-only Ethernet/Kaspersky üzerinde TCP sampling başarısı, başka sınıfa/IPv6'ya aktarılmaz. Private endpoint bootstrap DNS'i altyapı trafiği olarak kaydedilir; uygulamanın DNS'iyle karıştırılmaz.

Kapsam/sözleşme tasarımı gerekli: sıradan browser'ın Discord ve ilgisiz sekmelerini aynı process/soket havuzunda çalıştırırken bütün encrypted metadata için kusursuz ayırabildiği varsayılamaz. Ayrı executable veya ayrı ağ sınırı bir uygulanabilir tasarım adayıdır; aynı executable altında yeni profil WFP AppID izolasyonu sağlamaz. Installer/helper için de yalnız dosyayı keşfetmek ilk-connect garantisi değildir.

Bu denetim build/test/executable/capture çalıştırmadı; servis, WFP, VPN, route, TUN veya sistem ayarı değiştirmedi. Aşağıdaki canlı işlemler gelecekte bakımcının ayrı yetkilendirdiği izole test ortamında yürütülmelidir. Üretim bilgisayarında AV bekletmesini zorlamak veya test binary çalıştırmak planın önkoşulu değildir.

## P0 — güvenlik sınırını ve kapanış kanıtını kur

| İş / bağlı bulgu | Somut teknik değişiklik ve sahip dosya/fonksiyon | Bağımlılık | Kapatmak için gerçek test / kabul |
|---|---|---|---|
| **P0-A: Sınıf ve hazır olma sözleşmesi** — SEC-004/005/006/007/008 | `cmd/aurasplit/commands.go:describeStatus`, `cmd/aurasplit/setup.go:runSetup`, `cmd/aurasplit/state_windows.go`, `internal/wfp/guard.go:Status`: desktop/updater/installer/helper/browser/DNS durumlarını ayrı tut. Zorunlu executable manifesti, persistent coverage readback, pending-enrollment ve eski-akış gate'i tamamlanmadan protected-ready gösterme. `SCM RUNNING`, TUN initialized, WG connectivity ve isolation verified ayrı alanlar olsun. Genel “Discord yalnız tünelden” mesajını koşula bağla. | İlk tasarım kararı; sonraki maddeler bu sözleşmeyi uygular. | L1 enable varyantı, L2/L7/L8/L14: coverage eksikken başarı gösterilmemeli; aynı koşuda protected akış fiziksele çıkmamalı. UI doğruluğu tek başına ağ kapanışı değildir. |
| **P0-B: Kanıt altyapısı** — SEC-013/014 | `tools/leaktest/capture.ps1`, `analyze.py:packets/analyze`, README: tüm etkin physical egress ve ayrı TUN ya da doğrulanmış eşdeğer recorder; timestamp/interface/direction/egress edge, PID/exe/süreç ömrü ve endpoint değişim korelasyonu. Drop/loss, boş capture, truncation/fragment ve bilinmeyen akışta INCONCLUSIVE. Exit 0 parser/gösterge sonucundan güvenlik PASS çıkarma. Exact upload hostunu engine'in suffix+exact sözleşmesiyle eşle; parent zone'u genişletme. Private artefakt ile redakte paylaşım export'unu ayır. | P0-A test sınıfları; diğer bütün kapanış testlerinden önce gerekli. | L1–L14'te bilinen direct test akışı pozitif kontrolü, WG akışı korelasyonu ve unrelated trafik kontrolü. L3 iki NIC, L9 boot-capable/dış kayıt, L10 resume kayıt sürekliliği; L11 tüm UDP, L13 encrypted-DNS telemetry. Parser fixture'ları ayrıca; ağ PASS yerine geçmez. |
| **P0-C: Eski direct akış gate'i** — SEC-007 | `setup.go:runSetup`, `commands.go:cmdStart/serviceRun`, `protect_windows.go:startProtection`: önce persistent block; sonra sahipliği doğrulanan korunan süreçlerin tam kapanış/restart gate'i veya güvenilir flow termination. TCP, UDP, helper/updater çocukları ve yeniden doğan süreçler dahil. Gate tamamlanmadan launch/ready açma; otomatik süreç kapatma tercihinin kullanıcı verisi etkisini ayrıca tasarla. Sadece restart mesajı yeterli değil. | P0-A; P0-B kanıtı. | **L1** koruma öncesi uzun WebSocket/TCP download/voice UDP açıkken enable; aynı flow ilkeden sonra fiziksele paket göndermemeli. L2→L1 ve L7 yeniden başlatma; yeni akışlar yalnız WG. Mevcut kayıtlı FAIL bu kanıtla kapanır. |
| **P0-D: Korunan akış kimliğini son çıkışa taşı** — SEC-003/009 | `internal/engine/config.go:buildConfig`, `engine.go:Run/newBox` ve gerekiyorsa sabit sürümlü SB entegrasyonu: kernel/WFP kimliği korunmuş ayrı protected ingress tasarla. Bu ingress final WG/reject; process lookup hatası direct'e düşmesin. Private-direct kararı protected kimlikten sonra olsun. Unrelated ingress direct kalmalı. `FindPid` family/wildcard iyileştirmesi yardımcıdır, güven sınırının yerine geçmez. | P0-A. Tasarım prototipi P0-B ile yanlış kimlik/unknown akış testi geçmeden üretime alınmaz. | L1/L5/L11: gerçek desktop/IP-target UDP, AF_INET/AF_INET6/wildcard/IPv4-mapped ve lookup failure injection; L6 VPN-only drop; L3 handover. Private/CGNAT listener ile L1/L4; unrelated TCP/UDP/LAN direct ve çalışır. Synthetic fault code testi + ayrı packet evidence gerekir. |
| **P0-E: Gelecek sürüm / installer / helper enrollment** — SEC-004/005/006 | `wfp/discover.go:DiscoverIn/discordExes`, `discover_windows.go`, `watch.go`, `guard.go:Reconcile`, `policy.go:Apply/PermitOnTunnel`, CLI launch yolu: bildirilen relative helper yolları için bounded/reparse-safe manifest; installer ve Temp child'ları için protected launch sınırı. Yeni yolun launch/connect'inden önce persistent commit. Watcher yalnız gecikme azaltır. Servis kapalıyken bağımsız launch'ı da koruyan sürümden bağımsız enforcement gerekir; broker dışı launch'a karşı güvence yoksa bunu eksik tasarım olarak bırak. Bütçede eski mevcut block'ları atıp yer açma; aktif/yeni sürüm için güvenli kapasite/retention tasarla. | P0-A/P0-D; helper eklenmeden budget hesabı güncellenmeli. | L8 gerçek auto-update ve fresh installer; ilk exe/ilk network/commit sırası. Ardından L2/L7/L9/L14 stopped-staged update, service gap ve bütçe/app-ID hataları. Dört helper ayrı voice/screen-share/update uyaranıyla L11; ağ üretmeyene PASS verilmez. Kök Update.exe ile installer sonuçları ayrı. |
| **P0-F: Browser fail-closed** — SEC-001 | `config.go:buildConfig` domain sınıflandırmasını tek güvenlik sınırı saymayı bırak; CLI enrollment ve WFP app-ID kapsamıyla ayrı browser executable/ağ ortamını zorunlu proxy/ingress'e bağla. Sıradan browser için destek gerekiyorsa bağlantı hedefine şifrelemeden önce erişen browser entegrasyonu, UDP bypass ve fallback engeli tasarla. Shared-IP/reverse-map tek başına yeterli değil. | P0-A/P0-D; ayrıca P0-G DNS. | L4 ayrı browser, aynı browser'da unrelated site, shared CDN, cache sıcak/soğuk, HTTP3/WebRTC; L13 DoH/ECH; L2/L6/L7/L9/L10/L14 boyunca direct Discord paket yok. İlgisiz web erişimini topluca kesen çözüm kabul edilmez. |
| **P0-G: Uygulama DNS'ini kalıcı koru** — SEC-002 | `config.go:buildConfig`, `paths` altında güvenli policy state, setup/service/recover/MSI yaşam döngüsü: listeli namespace için servis ömründen bağımsız guarded resolver/policy tasarla. NRPT adayı için çakışma, orijinal policy sahipliği, crash/boot ve rollback göster; Windows/browser native DoH ayrı ele alınmalı. “Bütün D DNS'i” için liste dışı delegated sorguların çağırıcı kimliğini de koruyan P0-D/browser sınırı gerekir. Tüm DNS Client'ı veya bütün shared DoH resolver443'ünü bloklama. | P0-A/P0-D/P0-F. Sistem DNS policy değişikliği tasarım ve migration/rollback incelemesi gerektirir; henüz uygulanması yetkilendirilmiş değildir. | L12 A/AAAA UDP/TCP53, soğuk cache; L13 native/browser DoH, DoT/DoQ; liste dışı kontrollü sorgu ile caller atfı. L2/L6/L7/L9/L14 ve rebuild aralığında fiziksele Discord DNS yok; unrelated çözümleme çalışır. Sadece qname görünmemesi PASS değildir. |
| **P0-H: İlk policy hatasında doğru davranış** — SEC-008 | `protect_windows.go:startProtection/onTunnelUp`, `guard.go:Reconcile/TunnelUp`, `setup.go:runSetup`: Apply ve tam dört-katman readback hazır olma kapısı. Eski block'ları koru; eksik/başarısız enrollment için pending+retry ve controlled launch engeli. LUID bulunamadığında “hiç block yok, permit gereksiz” yolunu güvenli hazır durum sayma. Engine'i başlatmamak tek başına unenrolled uygulamayı engellemez. | P0-A/P0-E; P0-D güvenilir sınır. | L1/L2/L7/L14 ilk kurulum ve recover sonrası Apply/AppID/LUID/BFE erişim hata varyantları. Eksik policy sırasında ne uygulama launch ne yanlış başarı; packet capture ile protected çıkış yok. Gerçek BFE'yi üretim PC'sinde bozma; izole fault seam ve ağ ortamı kullan. |

P0 maddeleri birden çok ayrı PR gerektirebilir; implementasyon kapsamını küçük tutmak güvenlik sözleşmesini küçültmez. Envantere helper eklemek P0-E'nin ilk kısmıdır; ilk-connect/servis-down garantisini tek başına tamamlamaz. Browser'ı açıkça best-effort diye belgelemek yanlış beklentiyi azaltır fakat istenen genel hedefin release gate'ini açmaz.

## P0 progress

2026-11-27 wave-1 inceleme düzeltmeleri; canlı ağ kapanışı **NOT TESTED**,
genel kamu beta kapısı **KAPALI**. Altı bulgunun kod düzeltmesi, ağ kabulü değildir.

- **P0-A/H:** sınıflar, SCM/TUN/probe/PROTECTION_READY ayrı; Apply/readback,
  manifest kapsamı, dinamik izin ve eski süreç kapısı tamamlanmadan hazır sayılmaz.
  Native koşul/weight/AppID içerik drift doğrulaması P1-C olarak açık.
- **P0-E part 1:** tek Go manifesti yalnızca Discord, DiscordPTB, DiscordCanary,
  DiscordDevelopment köklerini; kök Update.exe, bilinen app-* istemci/yardımcı
  göreli yollarını ve kök/SquirrelTemp kurucularını kapsar. Rastgele Discord*
  kökleri ve bilinmeyen EXE'ler kapsam dışıdır. Engine regex, discovery, süreç
  kapatma uygunluğu, sınıflar ve leaktest aynı sözleşmeyi kullanır. JSON eşliği
  regresyon testiyle denetlenir. Reparse denetimi ve mevcut blokları koruyan
  kapasite sınırları sürer. Enrollment öncesi launch/connect yarışı, protected
  launch ve kernel seviyesinde reparse TOCTOU sınırı **açık**.
- **P0-C:** SetTcpEntry ve tüm TCP resetleri kaldırıldı. Her manifest yolunun
  readback sonrası eşiğinden önce başlayan süreçler kapanana kadar kapı bekler.
  Okunamayan ilgili süreçler ve çocukları raporlanır; sessizce atılmaz.
  Otomatik yıkıcı eylem yoktur. Varsayılan Hayır `[y/N]` açık onayından sonra
  yalnızca tam manifest yolu eşleşen süreç, aynı handle üzerinden yol tekrar
  okunarak TerminateProcess ile kapatılır. Yol eşliği yayıncı/imza doğrulaması
  veya paket sahipliği garantisi değildir. Snapshot yarışları sürer.
- **P0-B:** analyzer üretilen executable manifestini kullanır ve run.json'daki
  kopyası eksik/farklıysa INCONCLUSIVE verir. Fiziksel kayıt koruma aktivasyonu
  öncesinde başlayabilir; TUN sonradan doğrulanmış bileşen eşlemesiyle eklenir.
  Gerekli TUN/paket kanıtı hiç görünmezse INCONCLUSIVE kalır.
### 30 Aralık 2026 güncellemesi · Genel yayın bekliyor

- P0-A/H ve P1-C için canlı AppID, koşul, katman, ağırlık ve arayüz doğrulaması eklendi. Okunamayan veya yalnızca önbellekte görülen kural hazır durumuna yetmez.
- P0-B için birleştirilmiş veya çelişkili kontrol kayıtları, eksik DNS verisi ve boş WireGuard paketleri sıkılaştırıldı. P0-C için süreç kapatma sırasında başlama zamanı tekrar denetlenir.
- P0-D için TUN içindeki sahipsiz TCP/UDP ve DNS, tünel veya ret işlemine tabidir. Özel hedefe korunan ya da sahipsiz bağlantı reddedilir. Yanlış süreç atfı hâlâ açık. P0-E için kısa güncelleme aralıklarında eski engeller tutulur. Yeni bir yolun ilk bağlantısı henüz garanti altında değildir.
- P0-F/G için özel Firefox denemesi ve DNS yönlendirici testleri eklendi. Normal tarayıcılar ve hizmet durmuşken Windows DNS yolu açık kalır.
- P1-A için hizmet hatalarında MSI engel silme işlemi durur. Geri alma sırasında kayıtlı yollar doğrulanır. P1-B/D için aynı arayüzde ağ geçidi ve IPv6 değişiklikleri izlenir.
- [Aday test notları ve kalan kanıtlar](../RELEASE_CANDIDATE.md) geçerlidir. Önceki bölümlerdeki bulgular tarihsel başlangıç durumudur.

Regresyon testleri sentetiktir. `internal/wfp` ve `internal/paths` test binary'leri
yerelde çalıştırılmaz; CI içindir. WFP/BFE, servis/recover/setup, süreç kapatma,
IPv4/IPv6/UDP retirement, gerçek helper/update ve capture kabulü **NOT TESTED**.
P0-D/F/G ve genel release kabul matrisi bu düzeltmelerle kapanmaz.

### İkinci inceleme sonrası düzeltme kapsamı

Kanonik olmayan tutulan bloklar tünel permitlerine taşınmaz. Default Discord
basename ve kurucu regex yönlendirmesi geri yüklenmiştir; manifest dışı yollar
`routed-not-fail-closed` durumudur, doğrulanmış kapsam değildir.
Eski akış eşikleri kesintisiz doğrulanmış enrollment nesillerine aittir;
retirement/prune veya discovery/Apply/readback kaybında iptal edilir. Apply öncesi
readback, aynı turda onarılan kaybı da yeni nesil yapar; recover yeni kapı kurar.
Süreç ilgisi PID/oluşturulma zamanı kimliğiyle tutulur. Okunamayan koruma öncesi
ve ebeveyn zinciri bilinmeyen süreçler PID/adıyla bekleme nedeni gösterilir;
kimlik çözülünce veya süreç kapanınca bekleme biter. İlgisiz erişilemeyen orphan
bekletebilir; Discord restartı yalnızca Discord süreçlerini emekliye ayırır.
Başlangıç zamanı hiç okunamıyorsa snapshot arası gizli PID değişimi ayırt edilemez;
bilinmeyen okunabilir özel EXE'ler ve launch yarışı hâlâ artık sınırdır.
Leaktest aktivasyon onay işaretinden önceki akışları temel kayıt olarak saklar;
sızıntı ve pozitif kontroller yalnızca işaret-son aralığında değerlendirilir.
İşaret eksik/geçersizse INCONCLUSIVE; politika doğrulaması operatör beyanıdır.
Canlı kabul ve genel release kapısı değişmez: **NOT TESTED / KAPALI**.

## P1 — kalıcılık, hata geri dönüşü ve non-Discord sürekliliği

| İş / bağlı bulgu | Teknik değişiklik | Bağımlılık | Canlı kapanış |
|---|---|---|---|
| **P1-A: MSI hata atomikliği** — SEC-012 | `internal/msiclean/cleanup_windows.go:Recover`: MSI Disable/Stop hatasında Remove'dan önce dön. `recover_state_windows.go:restoreRecoverState`, `AuraSplitTR.wxs` save/rollback sırasını koru; interaktif emergency recover'ın farklı semantiğini açık tut. Failure rollback sonrası P0-C eski-akış gate'ini değerlendir. Commit resume hatasının görünürlüğünü artır; Return=ignore sonucunu hazır koruma sanma. | P0-A/P0-C/P0-H. | L2/L7 maintenance uzantısı: Disable/Stop timeout, pending-service, rollback failure, upgrade/repair/full-uninstall ayrı. Başarısız kaldırma boyunca eski policy kalmalı; eski start/running/protected yollar restore edilmeli. İstenen başarılı disable/uninstall'ın direct açması hata değildir. |
| **P1-B: IPv6 ve çoklu NIC sürekliliği** — SEC-010 | `hostipv6.go:decideHostIPv6`, `hostipv6_windows.go`, `network_windows.go`, `engine.go:Run`, `config.go:buildConfig` ve ST no-v6 entegrasyonu: aile bazlı gerçek egress, adres/rota olayları, capability okuma hatasında açık degraded durum. Unrelated IPv6/AAAA davranışını global bloklamak yerine korunan kimliğe sınırla. ST değişikliği dependency patch/update olarak açıkça pinlenip incelenmeli. | P0-D/E/G V6 enforcement tamamlanmadan genel ST block kaldırılmaz. | L5 gerçek dual-stack ve IPv4-only WG profili; IPv6-only unrelated hedef, ikinci NIC, adres/::0 değişimi, IPv4 default NIC değişimi. L3 Ethernet↔Wi-Fi ve L10 resume; geçişin ilk paketinden rebuild/rate-limit sonuna kadar capture. |
| **P1-C: Policy drift readback** — SEC-011 | `guard.go:Reconcile`, `marshal_windows.go:parseFilter`, `policy.go:diff/Installed`, `backend_windows.go`: periyodik readback/provider change tetikleme; dört katman app-ID/action/weight/flags/conditions/sublayer doğrula. Envanter değişmediğinde drift görünmez kalmasın. | P0-H doğrulama sözleşmesi, P0-B kanıtı. | L2/L5/L7 izole yetkili filter silme/değiştirme/disabled varyantları; repair ve incomplete bildirimi, fiziksel kaçış kontrolü. Standart kullanıcı exploit varsayma. |
| **P1-D: Endpoint ve resume recovery** — SEC-015 | `hostipv6.go:resolvePeerHost`, `engine.go:Run/serve`, `network.go`, `probe.go`: TTL/alternatif endpoint ve aynı NIC gateway değişimi; mevcut sağlıklı instance'ı gereksiz yıkmadan güvenli yenileme. `service_windows.go:handler.Execute` power-event tetikleyicisini ve poll backstop'u değerlendir. Rebuild permit-before-close sırasını koru. | P0-D/E/G gap güvenliği; P1-B ağ seçimi. | L3 aynı-NIC DHCP/gateway ve Wi-Fi; L6 endpoint IP değişimi/ilk DNS IP erişilemez; L10 sleep/hibernate; L14 TUN recreation/LUID. WG payload direct'e düşmemeli, unrelated uygulamalar ağ erişilebilirken çalışmalı. |
| **P1-E: Broker/AV/diğer VPN uyumluluk sınırı** — SEC-016 ve ek yüzeyler | `policy.go:persistentFilters`, engine protected ingress ve destek belgeleri: loopback relay kullanan korunan akışın ikinci egress kimliğini kapsa veya bu modu açıkça destek dışı bırak. Başka VPN/WFP ürünleriyle hard permit/callout ve sabit TUN adı çatışmalarını incele; admin/kernel compromise'a direnç iddiası ekleme. | P0-D/F; P1-B/C. | L1/L2/L7 controlled local forwarder + gerçek desteklenen Discord proxy ayarı; AV açık; L3/L14 başka VPN kurulu/açık varyantları ayrı. Proxy gerçekten kullanılmıyorsa o test NOT TESTED; genel leak olmuş gibi raporlama. |

P1 güvenlik veya non-Discord internet koşulunu etkiliyorsa kamu beta öncesi zorunludur. Sadece stale endpoint recovery süresini iyileştiren, izolasyonu etkilemeyen P1-D performans kısmı kanıtlı sınırlama olarak ertelenebilir; güvenli gap ve resume davranışı ertelenemez.

## P2 — ölçümle gerekli optimizasyon ve anlaşılır kullanım

1. **Performans:** Güvenlik kapıları geçtikten sonra `guard.go` rescan/readback, `watch.go`, `engine.go` monitor ve `probe.go` schedule maliyetini normal/update/fault koşularında ölç. CPU/RAM/handle sayısı ve recovery gecikmesi için baseline oluştur; mevcut ölçülmemiş kullanım için sayı uydurma. Poll azaltma veya cache değişikliğini L3/L8/L10/L14 ilk-connect/gap güvenliğini tekrar doğrulamadan alma. Henüz NOT TESTED.
2. **UX ve metinler:** `README.md`, `SECURITY.md`, `ARCHITECTURE.md` ve CLI metinlerini nihai gerçek kapsamla eşleştir; audit raporundaki düzeltme tablosunu uygula. WG probe yeşili ile uygulama izolasyonu aynı rozet olmasın. Eksik helper/installer/browser/DNS sınıfı görünür olsun. P0-A yanlış güven mesajı güvenlik işidir; P2'ye ertelenmez.
3. **Kanıt işletimi:** Her release için binary hash/commit, işletim sistemi, provider, AV, NIC/V4/V6 yeteneği, sınıf/protokol/pencere, özel capture referansı ve redakte sonuç manifesti. Ham capture/sidecar, gerçek kullanıcı IP'leri, anahtarlar ve absolute kullanıcı yolları rapora/Git'e girmemeli. Otomatik export'u gerçek dosya incelemesiyle doğrula.

## Bağımlılık sırası ve bulgu kapanışı

Önerilen sıra: **P0-A → P0-B → P0-D tasarım ispatı → P0-C/E/H → P0-F/G → P1 güvenlik ve süreklilik → tam L matrisi → P2**. P0-C mevcut desktop sorununu daha erken dar bir değişiklikle düzeltebilir; bütün ürün izolasyonu için diğerleri yine gerekir. P1-A failure atomikliği bağımsız hazırlanabilir; merge/kapanış kanıtı P0-C/H ile birleşir.

| Kanonik bulgu | Kapanış işleri | Zorunlu L testleri |
|---|---|---|
| SEC-001 | P0-D/F/G | L4, L2, L6, L7, L9, L10, L13, L14 |
| SEC-002 | P0-D/G/F | L12, L13, L2, L6, L7, L9, L14; L1 liste dışı caller sorgusu |
| SEC-003 | P0-D | L1, L5, L6, L11; L3 hata/attribution varyantı |
| SEC-004 | P0-E/H | L8, L2, L7, L9, L14; budget ve staged-launch varyantları |
| SEC-005 | P0-E/D | L1, L2, L7, L8, L14 installer/Temp/özel yol |
| SEC-006 | P0-E | L8, L11, L2, L7, L14 her helper ayrı |
| SEC-007 | P0-C | L1 enable, L2→L1, L7; TCP ve UDP |
| SEC-008 | P0-A/E/H | L1, L2, L7, L14 ilk-policy fault |
| SEC-009 | P0-D | L1, L3, L4 private/CGNAT/bind ve L2 ModeBlock varyantı |
| SEC-010 | P1-B | L5, L3, L10; non-Discord IPv6-only kontrol |
| SEC-011 | P1-C | L2, L5, L7 drift injection |
| SEC-012 | P1-A/C | L2, L7 maintenance; L1 eski-flow rollback kontrolü |
| SEC-013 | P0-B | L1–L14 kayıt/attribution/kalite kapısı |
| SEC-014 | P0-B | L1, L4, L8 upload; L12 exact-host DNS |
| SEC-015 | P1-D | L3, L6, L10 endpoint DNS varyantı |
| SEC-016 | P1-E/D | L1, L2, L7 proxy/broker varyantı |

“Kod düzeltildi” ve “ağ kabulü geçti” ayrı kayıtlar olmalı. Bulgu ancak kök nedenin çözümü veya gerekçeli yeniden sınıflandırması ile gerekli gerçek testler birlikte değerlendirilerek kapatılır. Helper ağ üretmiyorsa mevcut sürüm için bu dar gözlem kaydedilir; yeni helper/sürüm için kapsam garantisi türetilmez. Bir Low bulgunun ertelemesi açık risk kaydı olabilir; High veya bu hedefi ihlal eden Medium için açıklama yazmak kapanış değildir.

## Kamu beta için açık release gate

**Aşağıdaki koşulların tamamı sağlanmadan istenen genel izolasyon hedefiyle yeni kamu beta yayımlanmasın:**

1. Desktop, kök Update.exe, installer/launcher/helpers ve browser için korunacak executable/ağ sınırı ve DNS sözleşmesi yazılı olsun; her sınıf ayrı raporlansın. Browser veya installer'ı sessizce kapsam dışına çıkararak aynı genel hedefe PASS verilmesin. Daha dar bir ürün kapsamına geçmek ayrı, açık ürün kararı gerektirir.
2. SEC-001/003/004/007 High'ları kapalı olsun. SEC-002/005/006/008/009/010/012 ile kanıt altyapısı SEC-013/014 dahil hedefi ihlal eden Medium'lar kapanmış olsun. İlk policy hatası, eski akış, staged update, helper/installer ve delegated DNS testten çıkarılmasın.
3. **L1–L14 gerçek ağ matrisi tamamlanmış olsun:** boot, start, connecting, VPN-only cut, stopped/crash, TUN removal, Ethernet↔Wi-Fi, sleep/resume, update, DNS failure, native IPv6, UDP/QUIC ve encrypted DNS. Her supported sınıf/protokol/pencere için atıflı egress kanıtı; eksik stimulus/packet loss/opaque attribution varsa INCONCLUSIVE/NOT TESTED ve kapı kapalı. Bir sınıfta FAIL varken birleşik PASS olamaz.
4. Pozitif uyaran kanıtı ve unrelated internet kontrolü her testte bulunsun. VPN-only drop sırasında fiziksel internet çalışırken unrelated site/download/DNS devam etsin; bütün browser'ı/svchost'u/IPv6'yı keserek elde edilen “sızıntı yok” sonucu kabul edilmesin. Fiziksel ağın bütünü kesikken unrelated erişimsizlik ayrıca hata sayılmasın.
5. En az WARP ve Proton için ayrı tekrar; IPv4-only ve gerçekten global dual-stack; Ethernet ve Wi-Fi handover. Mevcut PC'den bağımsız ikinci Windows test ortamında ve desteklenen güvenlik ürünü açıkken tekrar. Windows 10 desteği sürdürülecekse o ortam da test edilsin; mevcut Windows 11 sonucu Windows 10'a aktarılmasın. AV kapatma/istisna, sistem çapında IPv6 kapatma ve TLS interception kullanılmasın.
6. Failed MSI upgrade/uninstall/rollback, ilk WFP apply/AppID/LUID hatası, TUN recreation ve policy drift güvenlik kontrolleri izole ortamda geçsin. Başarılı bakım işlemi kaydı failure kapısını kapatmaz; rollback sonrası eski flow devam etmeme koşulu ayrıca geçsin.
7. Test edilen release candidate ile yayımlanacak binary/hash/dependency pinleri eşleşsin. Sadece handshake, `VPN_CONNECTIVITY_VERIFIED`, TUN socket adresi, analyzer exit 0, görünür ad yokluğu veya sentetik test başarısı izolasyon PASS'i olmasın. Düzeltme sonrasında ilişkili testler tekrar edilsin; ilgisiz kapsamda gereksiz test tekrarı yapılmasın.
8. Ürün/CLI/doküman iddiaları kanıtla eşleşsin; desteklenmeyen modlar ve açık Low sınırlamalar açıkça kayıtlı olsun. Özel kanıtlar repo dışında korunsun; paylaşılan raporda özel anahtar, gerçek kullanıcı adresi/kimliği/path veya raw capture bulunmasın.

Mevcut karar **KAPALI**; bu audit yeni canlı PASS üretmemiştir. Dar TCP gözlemlerini koruyarak raporlamak, genel hedefi tamamlanmış saymak değildir.

## Açık tasarım soruları ve arşiv kararı

- Sürümden bağımsız pre-connect enforcement hangi uygulanabilir Windows mekanizmasına dayanacak? Watcher ve yalnız controlled broker dışında launch nasıl engellenecek?
- Browser'ın tam kapsamı için ayrı executable/ağ ortamı kabul edilecek mi, yoksa aynı browser içinde güvenilir site ayrımı mı geliştirilecek? WFP'nin yalnız path kimliği profil ayrımı sağlamaz.
- Delegated DNS'in liste dışı sorgularında çağırıcı kimliği nasıl korunacak? NRPT adayı Windows/native DoH ve browser resolver davranışlarıyla nasıl doğrulanacak?
- Helper'ların gerçek network uyaranı nedir; hangileri yalnız yerel iş yapıyor? 25 Kasım policy 2/permit 3 tam yol ve zaman envanteri mevcut mu?
- Run 5 capture/hash/sidecar ile Run 6 socket kayıtları özel olarak mevcut mu? Paket düzeyinde tekrar için hangi recorder TUN, boot ve resume penceresini kapsayabiliyor?

`docs/audits/_work` silinmedi: A3 MTU/reserved/keepalive teşhisi ve A4 ayrıntılı SCM/AV/upgrade rollback açıklamalarının tamamı nihai raporlara alınmadı. Güvenlik bulguları eşlenmiştir; kaynak ayrıntılarının tam aktarımı koşulu sağlanmadığından dizin korunmuştur. Diğer ajan raporlarına dokunulmadı.
