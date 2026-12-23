package com.adshield.engine

/**
 * تصنيف استدلالي لنطاق غير موجود في أي قائمة.
 * الدرجة 0..100 تُبنى من إشارات مستقلة، والقرار النهائي في [AutoLearnPolicy].
 * مصمَّم ليكون محافظاً: كلمة ضعيفة وحدها لا تكفي للحجب التلقائي.
 */
object AdHeuristics {

    data class Score(val score: Int, val reasons: List<String>)

    /** نطاقات حرجة لا تُقيَّم أبداً (حتى لا ينكسر النظام أو تطبيقات أساسية). */
    private val safelist = listOf(
        "google.com", "googleapis.com", "gstatic.com", "googleusercontent.com", "android.com",
        "apple.com", "icloud.com", "microsoft.com", "windowsupdate.com", "live.com", "office.com",
        "whatsapp.com", "whatsapp.net", "github.com", "githubusercontent.com", "cloudflare.com",
        "amazonaws.com", "cloudfront.net", "akamaiedge.net", "mozilla.org", "wikipedia.org",
        "telegram.org", "signal.org", "youtube.com", "ytimg.com", "googlevideo.com"
    )

    /** منصات إعلانية/SDK معروفة: إشارة قوية. */
    private val sdkSuffixes = listOf(
        "doubleclick.net", "googlesyndication.com", "googleadservices.com", "applovin.com",
        "unityads.unity3d.com", "vungle.com", "ironsrc.com", "supersonicads.com", "chartboost.com",
        "inmobi.com", "adcolony.com", "mopub.com", "tapjoy.com", "mintegral.com", "mbridge.com",
        "pangleglobal.com", "smaato.net", "startappservice.com", "fyber.com", "adnxs.com",
        "criteo.com", "criteo.net", "taboola.com", "outbrain.com", "moatads.com", "adform.net",
        "rubiconproject.com", "pubmatic.com", "openx.net", "amazon-adsystem.com", "adsrvr.org",
        "pangle.io", "tiktokpangle.us", "pglstatp.com", "ads.heytapmobile.com", "adx-op-sg.heytapmobile.com"
    )

    /** كلمات إعلانية قوية (كلمة كاملة بين فواصل النطاق). */
    private val strongTokens = setOf(
        "ads", "ad", "adserver", "adservice", "adservices", "adsystem", "adtech", "advert",
        "adverts", "advertising", "adsense", "admob", "doubleclick", "adnxs"
    )

    /** كلمات ضعيفة: قد تكون مشروعة (تتبع شحنة مثلاً). */
    private val weakTokens = setOf(
        "analytics", "tracking", "tracker", "trackers", "track", "telemetry", "metrics", "pixel",
        "beacon", "beacons", "stats", "banner", "banners", "impression", "impressions", "creatives"
    )

    private val numberedAd = Regex("^(ad|ads|adv|adserver|track|tracking|pixel)[0-9]{1,3}$")

    fun isSafelisted(domain: String): Boolean = safelist.any { domain == it || domain.endsWith(".$it") }

    fun evaluate(domain: String, hits: Int): Score {
        val d = RuleEngine.normalize(domain)
        if (isSafelisted(d)) return Score(0, listOf("نطاق آمن مستثنى"))

        val reasons = ArrayList<String>()
        var score = 0

        if (sdkSuffixes.any { d == it || d.endsWith(".$it") }) {
            score += 70
            reasons.add("منصة إعلانية معروفة")
        }

        val labels = d.split('.')
        // نستبعد امتداد المستوى الأعلى (TLD) من التحليل
        val tokens = labels.dropLast(1).flatMap { it.split('-', '_') }.filter { it.isNotEmpty() }.toSet()

        val strong = tokens.filter { it in strongTokens }
        if (strong.isNotEmpty()) {
            score += (40 * strong.size).coerceAtMost(80)
            reasons.add("كلمات إعلانية: " + strong.joinToString())
        }
        val weak = tokens.filter { it in weakTokens }
        if (weak.isNotEmpty()) {
            score += (20 * weak.size).coerceAtMost(40)
            reasons.add("كلمات تتبّع: " + weak.joinToString())
        }
        if (labels.size > 2 && numberedAd.matches(labels.first())) {
            score += 25
            reasons.add("نمط خادم إعلاني مرقّم")
        }
        // التكرار الكثير يعزّز الإشارة، لكنه لا يصنع إشارة من العدم
        if (score > 0 && hits >= 5) {
            score += (hits / 5).coerceAtMost(10)
            reasons.add("متكرر ($hits)")
        }
        return Score(score.coerceAtMost(100), reasons)
    }
}
