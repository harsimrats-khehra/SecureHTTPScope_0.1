# SecureHTTPScope for Android

Kotlin + Jetpack Compose app that watches the *metadata* of your phone's HTTPS
connections through a visible VPN service, then asks your own SecureHTTPScope
server (see `api/`) to rate them. The screens follow the Home / Scan Details /
Threat Report design in the project mockup.

## What was verified, and what was not

| Part | Where | Status |
|---|---|---|
| IP/TCP/UDP parsing and building, checksums | `core/Packets.kt` | Compiled and tested on the JVM |
| TLS hello + certificate parser (real OpenSSL TLS 1.2/1.3 bytes, 1-byte chunks) | `core/TlsParser.kt` | Compiled and tested |
| DNS parser incl. name compression | `core/DnsParser.kt` | Compiled and tested |
| User-space TCP/UDP relay (handshake, 300 KB transfer, RST, FIN, window, pause) | `core/VpnEngine.kt` | Compiled and tested against local servers and a real `openssl s_server` |
| Metadata JSON accepted by the Python backend | `core/MetadataCollector.kt` | Contract-tested (`tests/test_android_backend.py`) |
| Gradle project, manifest, `VpnService`, notification, boot receiver, Compose UI, backend client | `app/` | **Written but NOT compiled or run.** No Android SDK or device was available. |

Expect to fix a few compile errors or API details the first time you build.
The relay has only been exercised on a JVM with a fake tunnel; real phones add
cases it has not seen (many parallel connections, IPv6 fallbacks, TCP options).

## Build

1. Install Android Studio (Koala or newer) and open the `android/` folder.
2. Let it sync Gradle (it creates the Gradle wrapper; none is committed).
3. Run on a real device (VPN does not work well on emulators).

## Run the backend the app talks to

```powershell
$env:SECUREHTTPSCOPE_API_KEY = "choose-a-long-random-value"
python -m uvicorn api.app:app --host 0.0.0.0 --port 8443 --ssl-keyfile key.pem --ssl-certfile cert.pem
```

In the app: Settings -> address `https://<your-pc-ip>:8443`, paste the API key,
*Save and test*. The certificate must be trusted by the phone (use a real
certificate, or install your own CA). Plain `http://` is allowed only for
`localhost` and `10.0.2.2` (emulator) for development.

## Background behaviour

- After the one-time consent screen and Android's VPN approval, protection
  starts by itself: when the app opens, after a reboot or an app update, and
  when Android restarts the service (`START_STICKY`).
- **Manual control always wins.** Pause records nothing but keeps your internet
  working. Stop switches the tunnel off and disables auto-start until you press
  Start. The notification has Pause/Resume and Stop buttons.
- Automatic start can be turned off in the Monitor tab. Scheduled upload
  ("Analyze automatically") is a separate switch, **off by default**.
- Android can still end background apps (battery savers, force-stop, another VPN
  taking over, reboot before first unlock). For the most reliable behaviour turn
  on *Always-on VPN* for the app and allow unrestricted battery use (shortcuts in
  Settings). This cannot be guaranteed from inside the app.

## Limits (stated in the app as well)

- No HTTPS decryption. TLS 1.3 hides certificates; QUIC (UDP 443) and Encrypted
  Client Hello cannot be inspected.
- HTTP security headers (HSTS, CSP...) are inside encrypted traffic and are not shown.
- IPv4 only (IPv6 is not routed into the VPN), no ICMP, no IP fragments.
- The relay does not implement TCP window scaling or SACK; throughput on very
  fast links will be lower than a native stack.
- The security score is a project-defined heuristic. "Unusual" flows are
  statistical outliers within the session, not evidence of an attack.

## Run the verified part yourself

```bash
python android/core-tests/run.py    # needs kotlinc, java, openssl on PATH
```
