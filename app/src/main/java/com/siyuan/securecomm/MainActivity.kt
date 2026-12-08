package com.siyuan.securecomm

import android.content.Context
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import org.json.JSONArray
import org.json.JSONObject
import java.net.Inet4Address
import java.net.NetworkInterface
import java.security.KeyPair
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

class MainActivity : ComponentActivity() {
    private lateinit var identity: KeyPair
    private lateinit var ownPublic: String
    private lateinit var ownFingerprint: String
    private var transport: SecureTransport? = null
    private val contacts = mutableStateListOf<Contact>()
    private val messages = mutableStateListOf<ChatLine>()
    private val peers = mutableStateListOf<LanPeer>()
    private val status = mutableStateOf("正在初始化安全身份…")

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        try {
            identity = Crypto.identity(this)
            ownPublic = Crypto.publicText(identity)
            ownFingerprint = Crypto.fingerprint(ownPublic)
            loadContacts()
            transport = SecureTransport(this, identity, ownPublic, ownFingerprint,
                { contacts.toList() },
                { contact, text, outgoing -> runOnUiThread { messages.add(ChatLine(contact.name, text, outgoing, now())) } },
                { value -> runOnUiThread { status.value = value } },
                { found -> runOnUiThread { peers.clear(); peers.addAll(found) } }
            ).also { it.start() }
            status.value = "安全身份已创建；接收端口 $CHAT_PORT"
        } catch (e: Exception) { status.value = "初始化失败：${e.message}" }
        setContent {
            MaterialTheme(colorScheme = lightColorScheme(primary = androidx.compose.ui.graphics.Color(0xFF6046A8))) {
                SecureCommApp()
            }
        }
    }

    private fun now() = SimpleDateFormat("HH:mm", Locale.getDefault()).format(Date())
    private fun loadContacts() {
        val raw = getSharedPreferences("securecomm", Context.MODE_PRIVATE).getString("contacts", "[]") ?: "[]"
        val arr = JSONArray(raw)
        for (i in 0 until arr.length()) {
            val o = arr.getJSONObject(i)
            contacts.add(Contact(o.getString("name"), o.getString("key"), o.optString("host"), o.optInt("port", CHAT_PORT)))
        }
    }
    private fun saveContacts() {
        val arr = JSONArray()
        contacts.forEach { arr.put(JSONObject().put("name", it.name).put("key", it.publicKey).put("host", it.host).put("port", it.port)) }
        getSharedPreferences("securecomm", Context.MODE_PRIVATE).edit().putString("contacts", arr.toString()).apply()
    }
    private fun localAddresses(): String = try {
        NetworkInterface.getNetworkInterfaces().toList().flatMap { it.inetAddresses.toList() }
            .filterIsInstance<Inet4Address>().filter { !it.isLoopbackAddress }.joinToString("、") { it.hostAddress ?: "" }
    } catch (_: Exception) { "请查看手机 Wi-Fi 详情" }

    @OptIn(ExperimentalMaterial3Api::class)
    @Composable private fun SecureCommApp() {
        var page by remember { mutableStateOf("home") }
        var selected by remember { mutableStateOf<Contact?>(null) }
        Scaffold(topBar = {
            TopAppBar(title = { Text("思远安全通讯") }, navigationIcon = {
                if (page != "home") TextButton(onClick = { page = "home" }) { Text("返回") }
            })
        }) { padding ->
            when (page) {
                "identity" -> IdentityPage(Modifier.padding(padding))
                "contacts" -> ContactsPage(Modifier.padding(padding), onChat = { selected = it; page = "chat" })
                "chat" -> selected?.let { ChatPage(it, Modifier.padding(padding)) }
                else -> HomePage(Modifier.padding(padding), onIdentity = { page = "identity" }, onContacts = { page = "contacts" })
            }
        }
    }

    @Composable private fun HomePage(modifier: Modifier, onIdentity: () -> Unit, onContacts: () -> Unit) {
        Column(modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(20.dp), verticalArrangement = Arrangement.spacedBy(14.dp)) {
            Text("点对点安全通信", style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.Bold)
            Text(status.value, color = MaterialTheme.colorScheme.primary)
            Card(Modifier.fillMaxWidth()) { Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("本机连接信息", fontWeight = FontWeight.Bold)
                Text("监听端口：$CHAT_PORT")
                Text("局域网地址：${localAddresses()}")
                Text("局域网设备发现：运行中")
            } }
            Button(onClick = onContacts, modifier = Modifier.fillMaxWidth()) { Text("联系人与加密聊天") }
            OutlinedButton(onClick = onIdentity, modifier = Modifier.fillMaxWidth()) { Text("我的安全身份 / 公钥") }
            Text("当前版本：0.2.0（安全通信 MVP）", style = MaterialTheme.typography.bodySmall)
            Text("重要：局域网发现与直连、RSA-OAEP/AES-GCM 加密及 RSA 签名已实现。跨互联网直连仅适用于公网可达或已配置端口转发的网络；NAT 穿透、信令和 TURN 中继尚未接入。", style = MaterialTheme.typography.bodySmall)
        }
    }

    @Composable private fun IdentityPage(modifier: Modifier) {
        val clipboard = LocalClipboardManager.current
        Column(modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Text("本机安全身份", style = MaterialTheme.typography.titleLarge)
            Text("身份指纹（请通过其他可信渠道核对）", fontWeight = FontWeight.Bold)
            SelectionText(ownFingerprint)
            Text("公钥（复制后通过可信渠道发送给联系人）", fontWeight = FontWeight.Bold)
            SelectionText(ownPublic)
            Button(onClick = { clipboard.setText(AnnotatedString(ownPublic)); status.value = "公钥已复制" }) { Text("复制公钥") }
            Text("私钥由 Android Keystore 保管，不会导出到联系人交换文本。", style = MaterialTheme.typography.bodySmall)
        }
    }

    @Composable private fun SelectionText(value: String) {
        Surface(color = MaterialTheme.colorScheme.surfaceVariant, shape = MaterialTheme.shapes.medium) {
            Text(value, Modifier.fillMaxWidth().padding(12.dp), style = MaterialTheme.typography.bodySmall)
        }
    }

    @Composable private fun ContactsPage(modifier: Modifier, onChat: (Contact) -> Unit) {
        var showAdd by remember { mutableStateOf(false) }
        var name by remember { mutableStateOf("") }
        var key by remember { mutableStateOf("") }
        var host by remember { mutableStateOf("") }
        var port by remember { mutableStateOf(CHAT_PORT.toString()) }
        Column(modifier.fillMaxSize().padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.SpaceBetween, modifier = Modifier.fillMaxWidth()) {
                Text("联系人", style = MaterialTheme.typography.titleLarge)
                Button(onClick = { showAdd = true }) { Text("添加联系人") }
            }
            Text("附近设备", fontWeight = FontWeight.Bold)
            if (peers.isEmpty()) Text("暂未发现局域网设备。请确认双方在同一 Wi-Fi，且应用保持打开。", style = MaterialTheme.typography.bodySmall)
            peers.forEach { peer ->
                Card(Modifier.fillMaxWidth().clickable { host = peer.host; port = peer.port.toString(); showAdd = true }) {
                    Column(Modifier.padding(12.dp)) { Text(peer.name); Text("${peer.host}:${peer.port}", style = MaterialTheme.typography.bodySmall) }
                }
            }
            Divider()
            if (contacts.isEmpty()) Text("尚无联系人。双方需要交换公钥，并通过可信渠道核对指纹。")
            contacts.forEach { contact ->
                Card(Modifier.fillMaxWidth().clickable { onChat(contact) }) {
                    Column(Modifier.padding(12.dp)) {
                        Text(contact.name, fontWeight = FontWeight.Bold)
                        Text("指纹：${contact.fingerprint}", style = MaterialTheme.typography.bodySmall)
                        Text("地址：${if (contact.host.isBlank()) "未设置" else "${contact.host}:${contact.port}"}", style = MaterialTheme.typography.bodySmall)
                    }
                }
            }
        }
        if (showAdd) AlertDialog(onDismissRequest = { showAdd = false }, title = { Text("添加 / 编辑联系人") },
            text = { Column(Modifier.heightIn(max = 440.dp).verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(name, { name = it }, label = { Text("联系人名称") })
                OutlinedTextField(key, { key = it }, label = { Text("对方完整公钥（Base64）") }, minLines = 3)
                OutlinedTextField(host, { host = it }, label = { Text("对方 IP / 公网域名") })
                OutlinedTextField(port, { port = it }, label = { Text("端口（默认 $CHAT_PORT）") })
                Text("添加前请与对方通过可信渠道核对完整指纹，不能仅凭聊天中收到的公钥建立信任。", style = MaterialTheme.typography.bodySmall)
            } }, confirmButton = { TextButton(onClick = {
                try {
                    val normalized = key.trim().replace("\\s".toRegex(), "")
                    val decoded = android.util.Base64.decode(normalized, android.util.Base64.DEFAULT)
                    java.security.KeyFactory.getInstance("RSA").generatePublic(java.security.spec.X509EncodedKeySpec(decoded))
                    val item = Contact(name.trim().ifBlank { "联系人" }, normalized, host.trim(), port.toIntOrNull() ?: CHAT_PORT)
                    contacts.removeAll { it.publicKey == item.publicKey }; contacts.add(item); saveContacts(); showAdd = false
                } catch (e: Exception) { status.value = "公钥格式无效：${e.message}" }
            }) { Text("保存") } }, dismissButton = { TextButton(onClick = { showAdd = false }) { Text("取消") } })
    }

    @Composable private fun ChatPage(contact: Contact, modifier: Modifier) {
        var draft by remember { mutableStateOf("") }
        Column(modifier.fillMaxSize().padding(12.dp)) {
            Text("与 ${contact.name} 的加密聊天", style = MaterialTheme.typography.titleLarge)
            Text("${contact.host}:${contact.port} · ${contact.fingerprint.take(24)}…", style = MaterialTheme.typography.bodySmall)
            LazyColumn(Modifier.weight(1f).fillMaxWidth(), contentPadding = PaddingValues(vertical = 12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                items(messages.filter { it.peer == contact.name }) { line ->
                    Surface(color = if (line.outgoing) MaterialTheme.colorScheme.primaryContainer else MaterialTheme.colorScheme.surfaceVariant, shape = MaterialTheme.shapes.medium) {
                        Column(Modifier.fillMaxWidth().padding(10.dp)) { Text(if (line.outgoing) "我 · ${line.time}" else "${line.peer} · ${line.time}", style = MaterialTheme.typography.labelSmall); Text(line.text) }
                    }
                }
            }
            Row(verticalAlignment = Alignment.CenterVertically) {
                OutlinedTextField(draft, { draft = it }, Modifier.weight(1f), placeholder = { Text("输入消息") }, maxLines = 4)
                Spacer(Modifier.width(8.dp))
                Button(onClick = { if (draft.isNotBlank()) { val text = draft; draft = ""; transport?.send(contact, text) } }) { Text("发送") }
            }
            Text(status.value, style = MaterialTheme.typography.bodySmall)
        }
    }

    override fun onDestroy() { transport?.stop(); super.onDestroy() }
}
