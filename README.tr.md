# Karasu DPI: Türkçe kullanım

Discord gibi engelli siteleri açmaya yarayan küçük bir Windows uygulaması. VPN değildir: internetin başka bir sunucudan geçmez, IP adresin değişmez.

**[Son sürümü indir](../../releases/latest)** · [English](README.md)

**Güncel sürüm: 26.12.5.** 26.12.4'ün küçük bir düzeltme sürümüdür, yöntemler aynıdır. Önceki sürümlerde Türk Telekom ve Superonline'dan gelen raporlarda denenen engelli adreslerin hepsi açıldı. 26.12.4 o yöntemleri korudu, düzeltti ve dört yeni yöntem ekledi. Yeniler taklit engel kutularında ve engelsiz bir internette sıradan sitelerle denendi; gerçek sağlayıcılarda ne yaptıklarını raporlar gösterecek. Sonuçlar sağlayıcıya, ağa ve siteye göre değişebilir. Sürüm numarası yıl, ay ve o ayın sürüm sırasından oluşur.

**En güncel güvenlik için her zaman son sürümü kullan.** Güvenlik ve hata düzeltmeleri yalnızca yeni sürümde çıkar, eski sürümler güncellenmez.

## 26.12.5'te düzeltilen
- **Secure DNS artık uygulamanın adını söylemiyor.** Önceden Cloudflare, Google, Quad9 ya da kendi DNS sunucun, soruyu hangi programın sorduğunu görüyordu.
- **Uygulamanın klasörleri daha sıkı denetleniyor.** Uygulama tanımadığı türden bir izin görürse klasöre güvenmiyor. Önceki denetimin kötüye kullanılabildiği bir yol bulunmadı.

## 26.12.4'te yeni
- **Scan:** Bütün yöntemleri sitelerinde dener, her birinin neyi ne kadar hızlı açtığını yan yana gösterir. Engelleyen kutu hakkında bulabildiğini de yazar. Beğendiğini tek tıkla seçersin.
- **Dört yeni yöntem:** Eskilerden başka hilelere dayanırlar. Auto onlara kendisi geçer, ama yalnız bilinen yöntemler hiçbir siteyi açamayınca.
- **Eski yöntemler gözden geçirildi:** Hatalar düzeltildi. Her yöntemin yanında raporların ne dediği yazar: **Proven** (kanıtlı), **Reserve** (yedek), **Experimental** (deneme).
- **Send report:** Raporu hazırlar, okumanı sağlar ve GitHub'da hazır bir form açar. Uygulama kendisi hiçbir şey göndermez.
- **Internet speed:** İnternetinin hızını ve gecikmesini uygulama olmadan ve uygulamayla ölçer, yalnız sen düğmeye basınca.
- **Connect'ten sonra** panel bir kez hatırlatır: hâlâ bağlanamayan programı kapatıp yeniden aç.

## Kullanım
1. [Son sürümün](../../releases/latest) sayfasından kurulum dosyasını (`karasu-dpi-<sürüm>-setup.exe`) indir. VPN'i ve benzer araçları kapat.
2. Dosyayı aç, yönetici iznine "Evet" de, **Install**'a bas. Windows "bilinmeyen yayıncı" uyarısı gösterebilir, çünkü dosya imzalı değil. Bitince **Open Karasu DPI**'ye bas; sonraki seferlerde Başlat menüsünden açarsın.
3. Saatin yanındaki kalkan simgesine tıkla, **Connect**'e bas. Simgeyi göremezsen **^** okuna bak.
4. **Connected** yazınca siteyi ya da programı aç. Program zaten açıksa önce tamamen kapatıp yeniden başlat.

Yöntem aramak bir iki dakika sürebilir. Listen büyükse bu süre uzayabilir.

Küçük panelde bağlantı durumu ve hızlı seçimler vardır. **Advanced** dört sayfa açar: **Sites**, **Network**, **Test** ve **Settings**.

## Siteler
**Sites** sayfasında uygulamanın açtığı siteler durur. Discord, Roblox, Wattpad, Pastebin, Bitly ve archive.today hazır gelir.
- **Eklemek için** yeşil **+** düğmesine bas, adresi (`site.com`) ya da bilinen adını (`Twitch`) yaz. İstediğin kadar site ekleyebilirsin.
- **Siteye tıklarsan** adreslerini görürsün. Fareyi bir adresin üzerine getirince açma kapama tuşu çıkar. **Edit** ile adres ekleyebilir ya da silebilirsin; sildiğin hazır adresleri aynı yerdeki **Restore** geri getirir. **Discover** siteye ait olabilecek başka adresler arar. Bulunanlar sen yeşil **+** ile onaylamadan kullanılmaz.
- **İşine yaramayanı** kırmızı **−** ile çıkar. Yanlışlıkla silersen birkaç saniye içinde **Undo** de. Uygulama, listendeki sitelerin en çoğunu açan yöntemi seçer.
- Bağlanınca her sitenin sonucunu görürsün: **Reachable** açılıyor, **Not opened** yöntem açamadı, **Partly open** bir kısmı açılıyor, **No answer** siteye ulaşılamadı, **Idle** kapalı.
- Bağlıyken bir siteyi açıp kapatmak ya da çıkarmak **Apply**'a basınca uygulanır; yeni eklenen adresler hemen kullanılır.

## Profiller
**Network** sayfasında ev, mobil gibi ağlar için ayrı ayar saklayabilirsin. **Manage** altında ad yazıp yeşil **+** ile oluştur; ayarları değiştirince **Save** de. **Follow the network** açıkken uygulama, bir ağda seçtiğin profile o ağa dönünce kendisi geçer.

## Ağ ayarları

- **DPI method:** Auto, normal bağlantıları koruyarak listedeki sitelerin en çoğunu açan yöntemi arar. İstersen bir yöntem seçebilirsin.
- **Secure DNS:** Auto önce çalışan bir sağlayıcıyla hemen bağlanır, sonra arka planda Cloudflare, Google ve Quad9'u karşılaştırır: sitelerinden daha çoğunu açan kazanır; eşitse adreslerine belirgin biçimde daha hızlı bağlanılan seçilir. Seçim ağa göre hatırlanır. Bu karşılaştırma için etkin sitelerinin adları üç sağlayıcıya da sorulur (yerel adlar sorulmaz). Bunu istemiyorsan bir sağlayıcıyı elle seç; o zaman karşılaştırma yapılmaz. **Custom DoH** ile kendi HTTPS adresini girebilir, **Off** ile güvenli DNS'i kapatabilirsin.
- **Targeted:** DPI işlemlerini seçtiğin sitelere odaklar. **General** daha geniş bir trafik kapsamına sahiptir ve bazı uygulamaları etkileyebilir.
- **Block QUIC:** Uygun hedeflerde QUIC bağlantı denemelerini engelleyerek tarayıcının TCP'ye geçmesini teşvik eder.

## Scan: hangi yöntem sende çalışıyor?
**Network** sayfasında **DPI method** yazısının yanındaki **Scan**'e, sonra **Start**'a bas. En fazla iki dakika sürer. Bu sırada bağlantı kesilir, bitince ya da **Cancel** deyince eski hâline döner.
- Her satır bir yöntemdir. **Small** programların, **Browser** tarayıcıların gönderdiği türden bir mesajla kaç sitenin açıldığını gösterir. **Time** açılma süresi, **Resent** Windows'un yeniden göndermek zorunda kaldığı mesajların payıdır; az olması iyidir.
- Scan hiçbir şeyi kendisi değiştirmez. Bir yöntemi kullanmak istersen satırındaki **Use**'a, sonra **Apply**'a bas.
- **What blocks here** bölümü, engelin nasıl çalıştığı hakkında bulunanları yazar.

## Bağlantı testi
**Test** sayfasında **Run test** en fazla 48 etkin siteyi üç aşamada dener: uygulama olmadan, yalnızca güvenli DNS ile, DNS ve DPI yöntemiyle birlikte. Ölçüm sınırı nedeniyle denenmeyen site sayısı sonuçta belirtilir. Test sırasında bağlantı kısa süre kesilir, bitince ya da iptal edince eski hâline döner. **Copy summary** kısa bir özeti panoya kopyalar; eklediğin sitelerin adı yazmaz.

Test önce uygulama olmadan internetinin kendisine bakar ve **Your Internet** satırında sonucu yazar: **Works** (internetin sağlam), **Problem** (sorun internetinde) ya da **Not clear** (kesin değil; örneğin VPN veya başka bir DPI aracı açıkken). Aynı sonuç özette ve tam raporun başında da vardır.

## İnternetimi ölç
**Test** sayfasında **Internet speed**'e, sonra **Start**'a bas. İndirme ve yükleme hızını, gecikmeyi, gecikmenin ne kadar değiştiğini ve kayıp denemeleri önce uygulama olmadan, sonra uygulamayla ölçer; böylece uygulamanın internetini yavaşlatıp yavaşlatmadığını görürsün.
- **En fazla 100 MB** harcar ve orada durur. Mobil internette buna dikkat et. Kendiliğinden hiç çalışmaz.
- Bir iki dakika sürer. Bağlantı bu sırada kesilir, bitince ya da **Cancel** deyince eski hâline döner.
- Sonuç, **Copy summary** ile kopyalanan özette ve bundan sonra hazırladığın raporda yer alır.
- Prag ya da Frankfurt'taki herkese açık bir LibreSpeed sunucusunu kullanır. Bu sunucu, girdiğin her site gibi IP adresini görür; bu uygulamayı kullandığını öğrenmez.

## Rapor gönder
Bundan sonra ne yapılacağına Türkiye'den gelen raporlar karar veriyor. Her şey çalışsa da gönder, çalışmıyorsa asıl o zaman gönder.
1. Önce **Network → Scan** yap ve bitmesini bekle; sonucu rapora girer.
2. **Test → Send report** sayfasında **Make report**'a bas. En fazla iki dakika sürer.
3. **Open file** ile dosyayı aç ve oku. IP adresin ve bilgisayar adın gizlenir; sağlayıcının adı, Windows sürümün ve hangi yöntemlerin çalıştığı yazar. Senin eklediğin siteler adıyla değil, "own site 1" diye geçer.
4. **Open form** GitHub'daki formu tarayıcında, raporu da klasöründe açar. Soruları yanıtla (sağlayıcın, ev mi mobil mi, ne açıldı), dosyayı forma sürükle.

**Form herkese açıktır:** Yazdıklarını ve eklediğin dosyayı herkes okuyabilir, yanında GitHub adın görünür. Uygulama hiçbir şey göndermez, formun adresine de senin hakkında hiçbir şey koymaz.

Dosyada ve kopyalanan özette bir **Report code** bulunur (örnek: `K7F3-Q2MD`). Rastgeledir, bilgisayarında bir kez üretilir ve yalnızca aynı bilgisayardan gelen raporların birbirine bağlanmasını sağlar; böylece iki raporun iki ayrı kişi sanılmaz. Donanımından, adresinden veya adından türetilmez, uygulama onu kendiliğinden hiçbir yere göndermez. Herkese açık formda raporlarını birbirine ve GitHub adına bağlar. Yenisini istersen `%ProgramData%\KarasuDPI\report-code.txt` dosyasını sil.

## Sorun olursa
- **Connection failed:** **Run Test** bağlantısına tıkla, sayfadaki açıklamayı oku. Antivirüs engellediyse izin ver, sonra **Retry Connect** de.
- **Not getting through:** Uygulama kendiliğinden denemeye devam eder. Olmuyorsa raporu gönder.
- **Her şeyi geri almak için:** Simgeye sağ tıkla, **Quit Karasu DPI** de. İnternetin eski hâline döner. **Start with Windows** açıksa önce onu kapat, yoksa bilgisayar açılınca yeniden başlar.
- **İnternet giderse:** Uygulama 90 saniye bekler (açılışta ve uykudan sonra 5 dakika), internet dönünce kaldığı yerden sürer. Daha uzun sürerse bağlantıyı kapatır, **Connect**'e yeniden basman gerekir.
- **Ayar değiştirince:** Bağlıyken yaptığın değişiklikler bekler. **Apply** hepsini tek yeniden bağlanmayla uygular, **Discard** geri alır.
- **Kaldırmak için:** Windows ayarlarındaki **Yüklü uygulamalar** listesinden kaldır. Uygulama açıksa kapatmanı ister, sonra kendisi devam eder. Ayarların, sen istemedikçe silinmez.
- **Yeni sürüme geçmek için:** Yeni kurulum dosyasını indirip aç; ayarların kalır. Uygulama günde bir kez GitHub'da yeni sürüm olup olmadığına bakar ve varsa haber verir; kendisi bir şey indirmez. **Settings** sayfasından kapatabilirsin.

## Gizlilik
Trafiğin kendi bilgisayarında işlenir. Hesap yoktur, uygulama kullanım verisi göndermez. Kendisinin kurduğu bağlantılar:

| Ne zaman | Kiminle | Ne için |
| --- | --- | --- |
| Bağlanırken | ipinfo.io, olmazsa IP.SB | Sağlayıcını tanımak için |
| **Secure DNS** açıkken | Kullanılan DNS sağlayıcısı | Bilgisayarının aradığı adlar ve sabit bir deneme adı |
| **Secure DNS** **Auto**'dayken | Cloudflare, Google ve Quad9 | Ağ başına yaklaşık günde bir kez, etkin sitelerinin adları (en çok 16 adres), cevapları karşılaştırmak için |
| Siteler denenirken | Etkin sitelerin ve birkaç kontrol sitesi | Açılıyorlar mı |
| Adres aranırken | **My Sites**'a eklediğin site | Hangi başka adresler ona ait |
| Bağlantı testi ve raporda | Ayrıca herkese açık DNS adresleri ve yönlendiricin | İnternetin kendisi çalışıyor mu |
| **Scan** | Etkin sitelerin ve example.com gibi bir kontrol sitesi | Hangi yöntem neyi açıyor. Engelin nasıl çalıştığını anlamak için kontrol sitesine hazır listedeki engelli bir sitenin adı gönderilir, senin eklediğin sitelerin adı asla gönderilmez |
| **Internet speed**, yalnız **Start**'a basınca | GitHub (`raw.githubusercontent.com`) | Bu projenin küçük bir dosyası okunur: ölçüm sunucularından biri kapatıldı mı? GitHub IP adresini görür |
| **Internet speed**, ardından | Bir LibreSpeed sunucusu: Prag'da CESNET; cevap vermezse Prag'da Turris, sonra Frankfurt'ta Clouvider. Kapatılan sunucu atlanır | En fazla 100 MB rastgele veri gidip gelir. Sunucu IP adresini görür, sonucu ve bu uygulamayı kullandığını öğrenmez |
| **Send report** içinde **Open form** | GitHub, kendi tarayıcında | Boş bir form açılır; adresinde senin hakkında hiçbir şey yoktur |
| **Auto-check updates** açıkken | GitHub | Günde yaklaşık bir kez: yeni sürüm var mı |
