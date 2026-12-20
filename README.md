# Ypso Key Extractor (Android)

Unabhängige Android-Portierung von **[Baz00k/ypso-keys](https://github.com/Baz00k/ypso-keys)**:  
Originalprojekt: https://github.com/Baz00k/ypso-keys (Apache-2.0) – dort liegen CLI, Doku und Tests der Extraktion.

Liest den YpsoPump-Session-Schlüssel aus der **mylife App** auf einem **gerooteten** Android-Telefon
und speichert ihn als Session-Datei (`.session.json`, Schema v1) für **AAPS+** (`Import key` →
`Open session file`), damit kein Linux-PC/ADB nötig ist.

- **Extraktion offline, Key Exchange nicht:** Die Extraktion selbst braucht kein Internet – die App
  hat keine `INTERNET`-Berechtigung, keinen Server und kein Netzwerk. **Der Key Exchange davor
  braucht aber Internet:** Die echte mylife App handelt den Schlüssel mit der Pumpe und dem
  Vendor-Backend (ProRegia) aus. Ohne gültige mylife-Session gibt es nichts zu extrahieren; für
  einen neuen Schlüssel muss die mylife App mit Internet einen neuen Key Exchange mit der Pumpe
  machen – erst danach wieder extrahieren.
- **Root nötig** (Magisk/KernelSU) auf dem Quelltelefon mit der mylife App; das AAPS-Telefon
  braucht kein Root.
- Getestete Kombination laut ypso-keys: mylife App 2.6.1.001, Android 15, Frida 17.17.0.
  Andere/myLife-Versionen sind ungetestet. CamAPS wird nicht unterstützt.
- Enthält `frida-inject` 17.17.0 (android-arm64) und `agent.js` aus ypso-keys.

## Bauen

Voraussetzungen: JDK 21, Android SDK (Platform 35), Gradle Wrapper ist enthalten.

```bat
set JAVA_HOME=C:\Program Files\Android\Android Studio\jbr
gradlew.bat assembleDebug
```

APK: `app\build\outputs\apk\debug\app-debug.apk` (ca. 27 MB).

Installieren z. B. per Datei aufs Telefon kopieren oder `adb install -r app-debug.apk`.

## Bedienung

1. Auf dem **gerooteten Quelltelefon** mit der echten mylife App (Pumpe dort verbunden,
   gültiger `sharedKey` vorhanden) die App starten.
2. Root-Anfrage von Magisk/KernelSU bestätigen.
3. **Schlüssel auslesen** tippen. Ablauf:
   - prüft Root, mylife App, Daten;
   - kopiert `frida-inject` + erzeugtes Skript nach `/data/local/tmp/ypso-keys`;
   - stoppt mylife, schaltet Bluetooth kurz aus (wie ypso-keys es verlangt);
   - startet mylife angehalten unter Frida, liest `sharedKey`, `sharedKeyDate`,
     `rebootCounter` und die Pumpe aus der mylife-Datenbank;
   - prüft, dass die mylife-Preferences unverändert sind;
   - stoppt mylife, schaltet Bluetooth wieder ein, räumt auf.
4. Ergebnis: `Downloads/YpsoKeys/ypso-session-<serial>-<datum>.session.json`.
   Anzeige von Seriennummer, MAC, Datum, Fingerabdruck – **nie** der Schlüssel.
5. In AAPS+ (YpsoPump-Seite) **Import key → Open session file** wählen und die Datei aus
   `Downloads/YpsoKeys` auswählen. Danach die Datei löschen – sie enthält den Schlüssel
   im Klartext. AAPS speichert ihn geschützt; die Quelldatei löscht AAPS nicht.

Wenn die App während der Extraktion beendet wird, räumt sie beim nächsten Start auf
(Frida-Prozess beenden, mylife stoppen, Bluetooth wiederherstellen).

## Grenzen / Sicherheit

- Der Schlüssel gilt laut ypso-keys max. 28 Tage (App-Regel der Vendor-App; die Pumpe selbst
  prüft das Alter nach Research nicht). Erneutes Extrahieren erneuert denselben Schlüssel nicht:
  Nach Ablauf oder Ablehnung braucht die mylife App (mit Internet) einen neuen Key Exchange mit
  der Pumpe; den neuen Schlüssel dann extrahieren.
- Nur ein Controller gleichzeitig; ein Key Exchange einer anderen App macht den alten Schlüssel
  ungültig.
- Die Session-Datei ist ein Geheimnis (voller Pumpenzugriff). Nicht teilen, nicht in Cloud/ Git.
- Die App ist ein lokales Werkzeug, kein Medizinprodukt; Nutzung auf eigenes Risiko.
- „Teilen“-Button in der App verschickt die Datei nur an ein lokal gewähltes Ziel (Share-Sheet),
  die App selbst hat kein Netzwerk.

## Aufbau

```
app/src/main/kotlin/de/viktoschi/ypsoextract/
  MainActivity.kt   Oberfläche, Status, Ergebnis, Teilen
  Extractor.kt      Root-Shell, Lifecycle, Frida-Aufruf, Schema v1, MediaStore
app/src/main/assets/
  frida-inject      Frida 17.17.0 frida-inject (android-arm64), unkomprimiert
  agent.js          unverändertes ypso-keys agent.js
third_party/ypso-keys/  LICENSE, THIRD_PARTY_NOTICES.md, licenses/
```

## Herkunft / Lizenzen

- Extraktionslogik und `agent.js`: [Baz00k/ypso-keys](https://github.com/Baz00k/ypso-keys),
  Apache-2.0 (siehe `third_party/ypso-keys/`).
- `frida-inject` 17.17.0: [Frida](https://frida.re), siehe `third_party/ypso-keys/licenses/frida-COPYING`.
- Diese App: Kotlin, ohne AndroidX/Compose-Abhängigkeiten, nur Android-Framework.
