package com.siyuan.securecomm

import android.content.Context
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import org.json.JSONObject
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.Signature
import java.security.spec.MGF1ParameterSpec
import java.security.spec.X509EncodedKeySpec
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.OAEPParameterSpec
import javax.crypto.spec.PSource
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

const val CHAT_PORT = 47832
private const val KEY_ALIAS = "siyuan_securecomm_identity_v1"
private const val SERVICE_TYPE = "_siyuancomm._tcp."

 data class Contact(val name: String, val publicKey: String, val host: String = "", val port: Int = CHAT_PORT) {
    val fingerprint: String get() = Crypto.fingerprint(publicKey)
}

data class ChatLine(val peer: String, val text: String, val outgoing: Boolean, val time: String)
data class LanPeer(val name: String, val host: String, val port: Int)

object Crypto {
    private fun b64(bytes: ByteArray) = Base64.encodeToString(bytes, Base64.NO_WRAP)
    private fun un64(value: String) = Base64.decode(value, Base64.NO_WRAP)

    fun identity(context: Context): KeyPair {
        val ks = java.security.KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val existing = ks.getEntry(KEY_ALIAS, null) as? java.security.KeyStore.PrivateKeyEntry
        if (existing != null) return KeyPair(existing.certificate.publicKey, existing.privateKey)
        val generator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_RSA, "AndroidKeyStore")
        generator.initialize(
            KeyGenParameterSpec.Builder(KEY_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT or
                    KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY)
                .setKeySize(3072)
                .setDigests(KeyProperties.DIGEST_SHA256, KeyProperties.DIGEST_SHA1)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_RSA_OAEP)
                .setSignaturePaddings(KeyProperties.SIGNATURE_PADDING_RSA_PKCS1)
                .setUserAuthenticationRequired(false)
                .build()
        )
        return generator.generateKeyPair()
    }

    fun publicText(pair: KeyPair) = b64(pair.public.encoded)
    fun fingerprint(publicText: String): String = MessageDigest.getInstance("SHA-256")
        .digest(un64(publicText)).joinToString("") { "%02X".format(it) }.chunked(4).joinToString(":")

    private fun publicKey(text: String) = KeyFactory.getInstance("RSA").generatePublic(X509EncodedKeySpec(un64(text)))
    private fun oaep() = OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA1, PSource.PSpecified.DEFAULT)

    fun encrypt(message: String, recipient: Contact, sender: KeyPair, senderPublic: String, recipientFingerprint: String): String {
        val aes = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
        val iv = ByteArray(12).also { java.security.SecureRandom().nextBytes(it) }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, aes, GCMParameterSpec(128, iv))
        val encrypted = cipher.doFinal(message.toByteArray(Charsets.UTF_8))
        val wrap = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding")
        wrap.init(Cipher.ENCRYPT_MODE, publicKey(recipient.publicKey), oaep())
        val wrapped = wrap.doFinal(aes.encoded)
        val payload = JSONObject().put("from", senderPublic).put("to", recipientFingerprint)
            .put("wrapped", b64(wrapped)).put("iv", b64(iv)).put("data", b64(encrypted))
            .put("created", System.currentTimeMillis())
        val canonical = payload.toString()
        val signer = Signature.getInstance("SHA256withRSA")
        signer.initSign(sender.private); signer.update(canonical.toByteArray(Charsets.UTF_8))
        payload.put("signature", b64(signer.sign()))
        return payload.toString()
    }

    fun decrypt(json: String, ownPair: KeyPair, knownSender: Contact, ownFingerprint: String): String {
        val p = JSONObject(json)
        val signatureText = p.getString("signature")
        p.remove("signature")
        require(p.getString("to") == ownFingerprint) { "这条消息不是发给本设备的" }
        require(p.getString("from") == knownSender.publicKey) { "发送者身份与联系人公钥不匹配" }
        val verifier = Signature.getInstance("SHA256withRSA")
        verifier.initVerify(publicKey(knownSender.publicKey)); verifier.update(p.toString().toByteArray(Charsets.UTF_8))
        require(verifier.verify(un64(signatureText))) { "消息签名验证失败，消息可能被篡改" }
        val unwrap = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding")
        unwrap.init(Cipher.DECRYPT_MODE, ownPair.private, oaep())
        val aesBytes = unwrap.doFinal(un64(p.getString("wrapped")))
        val aes = javax.crypto.spec.SecretKeySpec(aesBytes, "AES")
        val decrypt = Cipher.getInstance("AES/GCM/NoPadding")
        decrypt.init(Cipher.DECRYPT_MODE, aes, GCMParameterSpec(128, un64(p.getString("iv"))))
        return String(decrypt.doFinal(un64(p.getString("data"))), Charsets.UTF_8)
    }
}

class SecureTransport(
    private val context: Context,
    private val identity: KeyPair,
    private val ownPublic: String,
    private val ownFingerprint: String,
    private val contacts: () -> List<Contact>,
    private val onMessage: (Contact, String, Boolean) -> Unit,
    private val onStatus: (String) -> Unit,
    private val onPeers: (List<LanPeer>) -> Unit
) {
    private val executor = Executors.newCachedThreadPool()
    private val running = AtomicBoolean(false)
    private var server: ServerSocket? = null
    private val nsd = context.getSystemService(Context.NSD_SERVICE) as NsdManager
    private var registration: NsdManager.RegistrationListener? = null
    private var discovery: NsdManager.DiscoveryListener? = null
    private val peers = mutableMapOf<String, LanPeer>()

    fun start() {
        if (!running.compareAndSet(false, true)) return
        executor.execute {
            try {
                server = ServerSocket(CHAT_PORT)
                onStatus("接收服务已启动，端口 $CHAT_PORT")
                while (running.get()) {
                    val socket = server!!.accept()
                    executor.execute { receive(socket) }
                }
            } catch (e: Exception) { if (running.get()) onStatus("接收服务异常：${e.message}") }
        }
        startDiscovery()
        registerService()
    }

    private fun receive(socket: Socket) {
        socket.use { s ->
            try {
                val line = s.getInputStream().bufferedReader().readLine() ?: return
                val from = JSONObject(line).getString("from")
                val contact = contacts().firstOrNull { it.publicKey == from }
                if (contact == null) { onStatus("收到未知设备消息：请先添加并核验对方公钥"); return }
                val text = Crypto.decrypt(line, identity, contact, ownFingerprint)
                onMessage(contact, text, false)
            } catch (e: Exception) { onStatus("收到的消息未通过验证：${e.message}") }
        }
    }

    fun send(contact: Contact, text: String) {
        executor.execute {
            try {
                require(contact.host.isNotBlank()) { "请先填写对方 IP 地址" }
                val envelope = Crypto.encrypt(text, contact, identity, ownPublic, contact.fingerprint)
                Socket().use { socket ->
                    socket.connect(java.net.InetSocketAddress(contact.host, contact.port), 8000)
                    socket.getOutputStream().bufferedWriter().apply { write(envelope); newLine(); flush() }
                }
                onMessage(contact, text, true)
                onStatus("已发送加密消息")
            } catch (e: Exception) { onStatus("发送失败：${e.message}") }
        }
    }

    private fun registerService() {
        val info = NsdServiceInfo().apply { serviceName = "思远-${android.os.Build.MODEL.take(12)}"; serviceType = SERVICE_TYPE; port = CHAT_PORT }
        val listener = object : NsdManager.RegistrationListener {
            override fun onServiceRegistered(serviceInfo: NsdServiceInfo) { onStatus("局域网服务已发布：${serviceInfo.serviceName}") }
            override fun onRegistrationFailed(serviceInfo: NsdServiceInfo, errorCode: Int) { onStatus("局域网发布失败：$errorCode") }
            override fun onServiceUnregistered(serviceInfo: NsdServiceInfo) {}
            override fun onUnregistrationFailed(serviceInfo: NsdServiceInfo, errorCode: Int) {}
        }
        registration = listener
        try { nsd.registerService(info, NsdManager.PROTOCOL_DNS_SD, listener) } catch (_: Exception) {}
    }

    private fun startDiscovery() {
        val listener = object : NsdManager.DiscoveryListener {
            override fun onDiscoveryStarted(type: String) {}
            override fun onStartDiscoveryFailed(type: String, code: Int) { onStatus("局域网发现启动失败：$code") }
            override fun onStopDiscoveryFailed(type: String, code: Int) {}
            override fun onDiscoveryStopped(type: String) {}
            override fun onServiceLost(info: NsdServiceInfo) { peers.remove(info.serviceName); onPeers(peers.values.toList()) }
            override fun onServiceFound(info: NsdServiceInfo) {
                if (info.serviceType.contains("siyuancomm")) try {
                    nsd.resolveService(info, object : NsdManager.ResolveListener {
                        override fun onResolveFailed(serviceInfo: NsdServiceInfo, code: Int) {}
                        override fun onServiceResolved(serviceInfo: NsdServiceInfo) {
                            val host = serviceInfo.host?.hostAddress ?: return
                            val peer = LanPeer(serviceInfo.serviceName, host, serviceInfo.port)
                            peers[peer.name] = peer; onPeers(peers.values.toList())
                        }
                    })
                } catch (_: Exception) {}
            }
        }
        discovery = listener
        try { nsd.discoverServices(SERVICE_TYPE, NsdManager.PROTOCOL_DNS_SD, listener) } catch (_: Exception) {}
    }

    fun stop() {
        running.set(false)
        try { server?.close() } catch (_: Exception) {}
        try { discovery?.let { nsd.stopServiceDiscovery(it) } } catch (_: Exception) {}
        try { registration?.let { nsd.unregisterService(it) } } catch (_: Exception) {}
        executor.shutdownNow()
    }
}
