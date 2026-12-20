// Reads the YpsoPump session key from the ProBluetooth key store (<hash>.pstore)
// of the app. Loaded after agent.js, which provides globalThis.__fridaBridge and
// globalThis.__donorContext.
(function () {
  "use strict";

  globalThis.__ypsoRead = function (config) {
    return new Promise(function (resolve, reject) {
      var bridge = globalThis.__fridaBridge;
      if (!bridge) {
        reject(new Error("BRIDGE_NOT_READY"));
        return;
      }
      bridge.performNow(function () {
        var stage = "context";
        try {
          var context = globalThis.__donorContext;
          if (context === null || context === undefined) {
            reject(new Error("CONTEXT_NOT_READY"));
            return;
          }
          stage = "bluetooth";
          var adapter = bridge.use("android.bluetooth.BluetoothAdapter").getDefaultAdapter();
          if (adapter !== null && adapter.getState() !== 10) {
            reject(new Error("BLUETOOTH_NOT_OFF"));
            return;
          }
          stage = "keystore";
          var KeyStore = bridge.use("java.security.KeyStore");
          var store = KeyStore.getInstance("AndroidKeyStore");
          store.load(null);
          if (!store.containsAlias(config.alias)) {
            reject(new Error("MASTER_KEY_MISSING"));
            return;
          }
          stage = "classes";
          var Prefs = bridge.use("androidx.security.crypto.EncryptedSharedPreferences");
          var keyType =
            "androidx.security.crypto.EncryptedSharedPreferences$PrefKeyEncryptionScheme";
          var valueType =
            "androidx.security.crypto.EncryptedSharedPreferences$PrefValueEncryptionScheme";
          var factoryNames = [];
          try {
            var Modifier = bridge.use("java.lang.reflect.Modifier");
            var methods = Prefs.class.getDeclaredMethods();
            for (var i = 0; i < methods.length; i++) {
              var method = methods[i];
              var params = method.getParameterTypes();
              if (
                params.length === 5 &&
                Modifier.isStatic(method.getModifiers()) &&
                String(method.getReturnType().getName()) === "android.content.SharedPreferences" &&
                String(params[0].getName()) === "java.lang.String" &&
                String(params[1].getName()) === "java.lang.String" &&
                String(params[2].getName()) === "android.content.Context"
              ) {
                keyType = String(params[3].getName());
                valueType = String(params[4].getName());
                factoryNames.push(String(method.getName()));
                break;
              }
            }
          } catch (_) {}
          // The static factory is renamed by the app's shrinker (e.g. write, b, create).
          for (var fallback of ["write", "b", "create", "a", "c", "d"]) {
            if (factoryNames.indexOf(fallback) < 0) factoryNames.push(fallback);
          }
          stage = "schemes";
          var KeySchemes = bridge.use(keyType);
          var keyScheme;
          try {
            keyScheme = KeySchemes.AES256_SIV.value;
          } catch (_) {
            keyScheme = KeySchemes.valueOf("AES256_SIV");
          }
          var ValueSchemes = bridge.use(valueType);
          var valueScheme;
          try {
            valueScheme = ValueSchemes.AES256_GCM.value;
          } catch (_) {
            valueScheme = ValueSchemes.valueOf("AES256_GCM");
          }
          var File = bridge.use("java.io.File");
          var dataDir = String(context.getApplicationInfo().dataDir.value);
          stage = "factory";
          var factory = null;
          for (var name of factoryNames) {
            var fn = Prefs[name];
            if (!fn) continue;
            try {
              factory = fn.overload(
                "java.lang.String",
                "java.lang.String",
                "android.content.Context",
                keyType,
                valueType
              );
              break;
            } catch (_) {}
          }
          if (factory === null) {
            reject(new Error("PREFERENCE_READ_FAILED_factory"));
            return;
          }
          stage = "read";
          var candidates = [];
          for (var prefsName of config.preferences) {
            var file = File.$new(dataDir + "/shared_prefs/" + prefsName + ".xml");
            if (!file.isFile()) continue;
            var plain = context.getSharedPreferences(prefsName, 0);
            if (
              !plain.contains("__androidx_security_crypto_encrypted_prefs_key_keyset__") ||
              !plain.contains("__androidx_security_crypto_encrypted_prefs_value_keyset__")
            ) {
              continue;
            }
            var prefs = factory.call(
              Prefs,
              prefsName,
              config.alias,
              context,
              keyScheme,
              valueScheme
            );
            var map = prefs.getAll();
            if (map === null) continue;
            var keys = map.keySet();
            var it = keys.iterator();
            var values = {};
            while (it.hasNext()) {
              var key = String(it.next());
              var value = map.get(key);
              values[key] = value === null ? null : String(value.toString());
            }
            if (values.sharedKey) {
              candidates.push({
                preferences: prefsName,
                shared_key: values.sharedKey,
                created_at: values.sharedKeyDate === undefined ? null : values.sharedKeyDate,
                reboot_counter:
                  values.rebootCounter === undefined ? null : values.rebootCounter
              });
            }
          }
          if (candidates.length === 0) {
            reject(new Error("NO_SHARED_KEY"));
            return;
          }
          stage = "version";
          var info = context.getPackageManager().getPackageInfo(config.package, 0);
          resolve({
            app_version: String(info.versionName.value),
            candidates: candidates
          });
        } catch (_) {
          reject(new Error("PREFERENCE_READ_FAILED_" + stage));
        }
      });
    });
  };
})();
