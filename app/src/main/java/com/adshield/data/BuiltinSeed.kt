package com.adshield.data

/** بذرة صغيرة تعمل دون إنترنت قبل أول مزامنة، ومصادر الاشتراك الافتراضية. */
object BuiltinSeed {

    val domains = listOf(
        "doubleclick.net", "googlesyndication.com", "googleadservices.com", "google-analytics.com",
        "adservice.google.com", "app-measurement.com", "pangle.io", "tiktokpangle.us", "ads.heytapmobile.com", "adx-op-sg.heytapmobile.com", "ads.heytapmobi.com", "mediago.com", "mobileadstrk.com", "adnxs.com", "adsrvr.org", "criteo.com",
        "criteo.net", "taboola.com", "outbrain.com", "moatads.com", "scorecardresearch.com",
        "applovin.com", "unityads.unity3d.com", "ads.unity3d.com", "vungle.com", "chartboost.com",
        "inmobi.com", "ironsrc.com", "supersonicads.com", "mopub.com", "adcolony.com", "tapjoy.com",
        "startappservice.com", "fyber.com", "mintegral.com", "mbridge.com", "pangleglobal.com",
        "smaato.net", "pubmatic.com", "rubiconproject.com", "openx.net", "amazon-adsystem.com",
        "bidswitch.net", "casalemedia.com", "adform.net", "2mdn.net", "serving-sys.com",
        "quantserve.com", "hotjar.com", "flurry.com", "an.facebook.com", "ads.twitter.com",
        "ads.tiktok.com", "analytics.tiktok.com", "ads.yahoo.com", "adsymptotic.com"
    )

    /**
     * أسماء خوادم DoH العامة: حجبها يجعل المتصفحات ذات «DNS الآمن» التلقائي ترجع إلى DNS النظام
     * فيراها التطبيق. (تطبيقنا يتصل بخادمه بالـ IP فلا يتأثر.)
     */
    val dohHosts = listOf(
        "doh.cleanbrowsing.org", "cloudflare-dns.com", "mozilla.cloudflare-dns.com", "dns.google",
        "dns.quad9.net", "dns.nextdns.io", "doh.opendns.com", "dns.adguard-dns.com", "doh.dns.sb"
    )

    /** قوائم الاشتراك الافتراضية (HTTPS فقط). يمكن للمستخدم إضافة غيرها، مثل OISD. */
    val sources = listOf(
        FilterSource(
            name = "StevenBlack Unified Hosts",
            url = "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"
        ),
        FilterSource(
            name = "AdGuard DNS Filter",
            url = "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt"
        ),
        FilterSource(
            name = "Peter Lowe's Ad Servers",
            url = "https://pgl.yoyo.org/adservers/serverlist.php?hostformat=hosts&showintro=0&mimetype=plaintext"
        )
    )
}
