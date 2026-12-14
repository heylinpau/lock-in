import { StatusBar } from 'expo-status-bar';
import { useState } from 'react';
import {
  ActivityIndicator,
  Keyboard,
  Pressable,
  StyleSheet,
  Text,
  TextInput,
  View,
} from 'react-native';
import { WebView } from 'react-native-webview';

const INITIAL_SERVER_URL =
  process.env.EXPO_PUBLIC_SERVER_URL || 'http://172.20.184.18:8001';

function normalizeServerUrl(value) {
  const parsed = new URL(value.trim());
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error('Use an http:// or https:// address.');
  }
  return parsed.toString().replace(/\/$/, '');
}

export default function App() {
  const [serverUrl, setServerUrl] = useState(INITIAL_SERVER_URL);
  const [activeUrl, setActiveUrl] = useState(INITIAL_SERVER_URL);
  const [urlError, setUrlError] = useState('');
  const [loadError, setLoadError] = useState('');
  const [loading, setLoading] = useState(true);

  function loadDashboard() {
    Keyboard.dismiss();
    setLoadError('');
    try {
      const nextUrl = normalizeServerUrl(serverUrl);
      setUrlError('');
      setServerUrl(nextUrl);
      setActiveUrl(nextUrl);
      setLoading(true);
    } catch {
      setUrlError('Enter a valid server URL, such as http://192.168.1.20:8001');
    }
  }

  return (
    <View style={styles.screen}>
      <StatusBar style="dark" />
      <View style={styles.connectionPanel}>
        <Text style={styles.brand}>LOCK IN</Text>
        <Text style={styles.title}>Device preview</Text>
        <Text style={styles.description}>
          Connect to the Lock In server running on your computer.
        </Text>
        <View style={styles.urlRow}>
          <TextInput
            accessibilityLabel="Lock In server URL"
            autoCapitalize="none"
            autoCorrect={false}
            keyboardType="url"
            onChangeText={setServerUrl}
            onSubmitEditing={loadDashboard}
            placeholder="http://192.168.1.20:8001"
            returnKeyType="go"
            style={styles.urlInput}
            value={serverUrl}
          />
          <Pressable
            accessibilityRole="button"
            onPress={loadDashboard}
            style={({ pressed }) => [
              styles.connectButton,
              pressed && styles.buttonPressed,
            ]}
          >
            <Text style={styles.connectButtonText}>Connect</Text>
          </Pressable>
        </View>
        {!!urlError && <Text style={styles.errorText}>{urlError}</Text>}
        <Text style={styles.hint}>
          Keep your tablet and computer on the same Wi-Fi network.
        </Text>
      </View>

      <View style={styles.webViewContainer}>
        {loading && !loadError && (
          <View style={styles.loadingOverlay}>
            <ActivityIndicator color="#2563EB" size="large" />
            <Text style={styles.loadingText}>Connecting to Lock In…</Text>
          </View>
        )}
        {!!loadError && (
          <View style={styles.errorPanel}>
            <Text style={styles.errorTitle}>Can’t reach the server</Text>
            <Text style={styles.errorMessage}>{loadError}</Text>
            <Text style={styles.errorMessage}>
              Check the address and confirm the server is running and reachable
              from this Wi-Fi network.
            </Text>
            <Pressable
              accessibilityRole="button"
              onPress={loadDashboard}
              style={styles.retryButton}
            >
              <Text style={styles.retryButtonText}>Try again</Text>
            </Pressable>
          </View>
        )}
        <WebView
          key={activeUrl}
          originWhitelist={['http://*', 'https://*']}
          onError={(event) => {
            setLoading(false);
            setLoadError(event.nativeEvent.description || 'Network request failed.');
          }}
          onHttpError={(event) => {
            setLoading(false);
            setLoadError(`The server returned HTTP ${event.nativeEvent.statusCode}.`);
          }}
          onLoadEnd={() => setLoading(false)}
          onLoadStart={() => {
            setLoading(true);
            setLoadError('');
          }}
          source={{ uri: activeUrl }}
          style={styles.webView}
        />
      </View>
    </View>
  );
}

const styles = StyleSheet.create({
  screen: {
    backgroundColor: '#F8FAFC',
    flex: 1,
  },
  connectionPanel: {
    backgroundColor: '#FFFFFF',
    borderBottomColor: '#E2E8F0',
    borderBottomWidth: StyleSheet.hairlineWidth,
    paddingBottom: 14,
    paddingHorizontal: 16,
    paddingTop: 10,
  },
  brand: {
    color: '#E11D48',
    fontSize: 11,
    fontWeight: '800',
    letterSpacing: 1.8,
  },
  title: {
    color: '#0F172A',
    fontSize: 21,
    fontWeight: '800',
    marginTop: 4,
  },
  description: {
    color: '#64748B',
    fontSize: 12,
    marginTop: 3,
  },
  urlRow: {
    alignItems: 'center',
    flexDirection: 'row',
    gap: 8,
    marginTop: 12,
  },
  urlInput: {
    backgroundColor: '#F8FAFC',
    borderColor: '#CBD5E1',
    borderRadius: 10,
    borderWidth: 1,
    color: '#0F172A',
    flex: 1,
    fontSize: 13,
    minHeight: 44,
    paddingHorizontal: 11,
  },
  connectButton: {
    alignItems: 'center',
    backgroundColor: '#2563EB',
    borderRadius: 10,
    justifyContent: 'center',
    minHeight: 44,
    paddingHorizontal: 15,
  },
  buttonPressed: {
    opacity: 0.8,
  },
  connectButtonText: {
    color: '#FFFFFF',
    fontSize: 13,
    fontWeight: '700',
  },
  hint: {
    color: '#64748B',
    fontSize: 11,
    marginTop: 8,
  },
  errorText: {
    color: '#BE123C',
    fontSize: 11,
    marginTop: 6,
  },
  webViewContainer: {
    flex: 1,
  },
  webView: {
    backgroundColor: '#F8FAFC',
    flex: 1,
  },
  loadingOverlay: {
    alignItems: 'center',
    backgroundColor: '#F8FAFC',
    bottom: 0,
    justifyContent: 'center',
    left: 0,
    position: 'absolute',
    right: 0,
    top: 0,
    zIndex: 1,
  },
  loadingText: {
    color: '#475569',
    fontSize: 13,
    marginTop: 10,
  },
  errorPanel: {
    alignItems: 'center',
    backgroundColor: '#FFFFFF',
    borderColor: '#FDA4AF',
    borderRadius: 16,
    borderWidth: 1,
    left: 20,
    padding: 18,
    position: 'absolute',
    right: 20,
    top: '30%',
    zIndex: 2,
  },
  errorTitle: {
    color: '#9F1239',
    fontSize: 16,
    fontWeight: '800',
    marginBottom: 8,
  },
  errorMessage: {
    color: '#475569',
    fontSize: 12,
    lineHeight: 18,
    marginBottom: 6,
    textAlign: 'center',
  },
  retryButton: {
    backgroundColor: '#E11D48',
    borderRadius: 10,
    marginTop: 8,
    paddingHorizontal: 16,
    paddingVertical: 10,
  },
  retryButtonText: {
    color: '#FFFFFF',
    fontSize: 12,
    fontWeight: '700',
  },
});
