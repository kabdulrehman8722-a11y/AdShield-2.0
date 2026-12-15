package com.example.adshield

import android.content.Context
import java.net.HttpURLConnection
import java.net.URL
import java.util.Locale

/**
 * Local DNS domain lists. A downloaded list is accepted only after basic
 * validation; the last known good list is retained if an update fails.
 */
class DomainBlocklist(context: Context) {
    private val prefs = context.getSharedPreferences("adshield_blocklists", Context.MODE_PRIVATE)

    @Volatile
    private var blocked: Set<String> = loadStored().ifEmpty { BUILT_IN }

    @Volatile
    private var allowed: Set<String> = emptySet()

    fun isBlocked(rawDomain: String): Boolean {
        val domain = normalize(rawDomain) ?: return false
        if (matches(domain, allowed)) return false
        return matches(domain, blocked)
    }

    @Synchronized
    fun addAllowedDomain(rawDomain: String): Boolean {
        val domain = normalize(rawDomain) ?: return false
        allowed = allowed + domain
        prefs.edit().putStringSet(KEY_ALLOW, allowed).apply()
        return true
    }

    @Synchronized
    fun removeAllowedDomain(rawDomain: String) {
        val domain = normalize(rawDomain) ?: return
        allowed = allowed - domain
        prefs.edit().putStringSet(KEY_ALLOW, allowed).apply()
    }

    fun blockedDomainCount(): Int = blocked.size

    /**
     * Downloads the maintained StevenBlack hosts list. This method should be
     * called from a worker thread, never the main thread.
     */
    fun update(): Boolean {
        var connection: HttpURLConnection? = null
        return try {
            connection = (URL(BLOCKLIST_URL).openConnection() as HttpURLConnection).apply {
                connectTimeout = 10000
                readTimeout = 15000
                requestMethod = "GET"
                setRequestProperty("User-Agent", "AdShield-Android/2.0")
                setRequestProperty("Accept", "text/plain")
            }

            if (connection.responseCode != HttpURLConnection.HTTP_OK) return false
            if (connection.contentLengthLong > MAX_DOWNLOAD_BYTES) return false

            val text = connection.inputStream.bufferedReader(Charsets.UTF_8).use { reader ->
                val out = StringBuilder()
                val buffer = CharArray(8192)
                var total = 0
                while (true) {
                    val count = reader.read(buffer)
                    if (count < 0) break
                    total += count
                    if (total > MAX_DOWNLOAD_BYTES) throw IllegalStateException("Blocklist is too large")
                    out.append(buffer, 0, count)
                }
                out.toString()
            }

            val parsed = parse(text)
            if (parsed.size < MIN_VALID_DOMAINS) return false

            blocked = parsed
            prefs.edit().putStringSet(KEY_BLOCKED, parsed).putLong(KEY_UPDATED, System.currentTimeMillis()).apply()
            true
        } catch (_: Exception) {
            false
        } finally {
            connection?.disconnect()
        }
    }

    fun lastUpdatedMillis(): Long = prefs.getLong(KEY_UPDATED, 0L)

    private fun loadStored(): Set<String> {
        allowed = prefs.getStringSet(KEY_ALLOW, emptySet())?.toSet() ?: emptySet()
        return prefs.getStringSet(KEY_BLOCKED, emptySet())?.toSet()
            ?.mapNotNull { normalize(it) }?.toSet().orEmpty()
    }

    private fun parse(content: String): Set<String> {
        val result = HashSet<String>()
        content.lineSequence().forEach { original ->
            val line = original.substringBefore('#').trim()
            if (line.isEmpty()) return@forEach
            val fields = line.split(Regex("\\s+"))
            val candidate = if (fields.size >= 2 && isIpAddress(fields[0])) fields[1] else fields[0]
            normalize(candidate)?.let { result.add(it) }
        }
        return result
    }

    private fun isIpAddress(value: String): Boolean =
        value == "0.0.0.0" || value == "127.0.0.1" || value == "::" || value == "::1"

    private fun normalize(value: String): String? {
        val domain = value.trim().trimEnd('.').lowercase(Locale.ROOT)
        if (domain.length !in 1..253 || domain.startsWith("*.") || domain.contains('/')) return null
        if (domain.any { !(it.isLetterOrDigit() || it == '-' || it == '.') }) return null
        val labels = domain.split('.')
        if (labels.size < 2 || labels.any { it.isEmpty() || it.length > 63 || it.startsWith('-') || it.endsWith('-') }) return null
        if (labels.last().length < 2) return null
        return domain
    }

    private fun matches(domain: String, domains: Set<String>): Boolean {
        var current = domain
        while (true) {
            if (current in domains) return true
            val dot = current.indexOf('.')
            if (dot < 0) return false
            current = current.substring(dot + 1)
        }
    }

    companion object {
        private const val BLOCKLIST_URL = "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"
        private const val MAX_DOWNLOAD_BYTES = 12 * 1024 * 1024
        private const val MIN_VALID_DOMAINS = 100
        private const val KEY_BLOCKED = "blocked_domains"
        private const val KEY_ALLOW = "allowed_domains"
        private const val KEY_UPDATED = "last_updated"
        private val BUILT_IN = setOf(
            "doubleclick.net", "googlesyndication.com", "googleadservices.com",
            "adservice.google.com", "adnxs.com", "adform.net", "advertising.com",
            "taboola.com", "outbrain.com", "popads.net", "popcash.net",
            "propellerads.com", "exoclick.com", "trafficjunky.net", "juicyads.com",
            "onclickads.net", "onclickalgo.com", "adsterra.com", "richads.com",
            "hilltopads.com", "monetag.com", "admaven.com", "bidvertiser.com",
            "zedo.com", "criteo.com", "rubiconproject.com", "openx.net",
            "pubmatic.com", "smartadserver.com", "33across.com"
        )
    }
}
