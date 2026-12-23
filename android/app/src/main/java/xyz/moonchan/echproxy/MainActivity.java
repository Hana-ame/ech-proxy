package xyz.moonchan.echproxy;

import android.Manifest;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.graphics.Typeface;
import android.net.Uri;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.PowerManager;
import android.system.Os;
import android.provider.Settings;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;
import androidx.appcompat.app.AppCompatActivity;
import java.net.InetAddress;

public class MainActivity extends AppCompatActivity {

    private static final int REQ_VPN_PREPARE = 201;

    private TextView statusView;
    private Button btnToggle;
    private Button btnOpenBrowser;
    private Button btnCopyAddr;
    private TextView logView;
    private ScrollView scrollView;
    private Handler handler;

    private static boolean hasOpenedBrowser = false;
    private int currentPort = 0;
    private boolean isRunning = false;

    static {
        try {
            System.loadLibrary("jni-wrapper");
        } catch (Throwable ignored) {}
    }

    // JNI function names match Go //export via jni_wrapper.c
    public static native int StartProxy(String bootstrapIP);
    public static native void StopProxy();
    public static native int GetProxyPort();
    public static native int IsEchReady();
    public static native String GetLogs();

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        try {
            Os.setenv("ECH_PROXY_DATA_DIR", getFilesDir().getAbsolutePath(), true);
        } catch (Throwable ignored) {}

        handler = new Handler(Looper.getMainLooper());

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(Color.parseColor("#1E1E1E"));

        LinearLayout controlPanel = new LinearLayout(this);
        controlPanel.setOrientation(LinearLayout.VERTICAL);
        controlPanel.setPadding(24, 24, 24, 16);
        controlPanel.setBackgroundColor(Color.parseColor("#252526"));

        String flavorTag = BuildConfig.ENABLE_VPN_SERVICE
            ? " [VPN Global · No-CA]"
            : " [Lite · Local HTTP/SOCKS5]";
        TextView titleView = new TextView(this);
        titleView.setText("ECH Proxy v" + BuildConfig.VERSION_NAME + flavorTag + " (build " + BuildConfig.VERSION_CODE + ")");
        titleView.setTextColor(Color.parseColor("#CCCCCC"));
        titleView.setTextSize(14);
        titleView.setTypeface(Typeface.DEFAULT_BOLD);
        controlPanel.addView(titleView);

        statusView = new TextView(this);
        statusView.setText("Status: Initializing...");
        statusView.setTextColor(Color.parseColor("#4EC9B0"));
        statusView.setTextSize(14);
        statusView.setPadding(0, 8, 0, 12);
        controlPanel.addView(statusView);

        LinearLayout buttonRow = new LinearLayout(this);
        buttonRow.setOrientation(LinearLayout.HORIZONTAL);

        btnToggle = new Button(this);
        btnToggle.setText(BuildConfig.ENABLE_VPN_SERVICE ? "Stop VPN" : "Stop Proxy");
        btnToggle.setOnClickListener(v -> {
            if (isRunning) {
                stopProxy();
            } else {
                startProxy();
            }
        });
        LinearLayout.LayoutParams btnToggleParams = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1.0f);
        btnToggleParams.setMargins(0, 0, 8, 0);
        buttonRow.addView(btnToggle, btnToggleParams);

        btnOpenBrowser = new Button(this);
        btnOpenBrowser.setText("Control Panel");
        btnOpenBrowser.setEnabled(false);
            btnCopyAddr.setEnabled(false);
        btnOpenBrowser.setOnClickListener(v -> {
            int port = currentPort > 0 ? currentPort : GetProxyPort();
            if (port > 0) {
                openBrowser(port);
            }
        });
        LinearLayout.LayoutParams btnOpenParams = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1.0f);
        btnOpenParams.setMargins(4, 0, 4, 0);
        buttonRow.addView(btnOpenBrowser, btnOpenParams);

        btnCopyAddr = new Button(this);
        btnCopyAddr.setText("Copy Addr");
        btnCopyAddr.setEnabled(false);
        btnCopyAddr.setOnClickListener(v -> {
            int port = currentPort > 0 ? currentPort : GetProxyPort();
            if (port > 0) {
                String addr = "127.0.0.1:" + port;
                ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
                if (cm != null) {
                    cm.setPrimaryClip(ClipData.newPlainText("ech-proxy", addr));
                    Toast.makeText(this, "Copied " + addr, Toast.LENGTH_SHORT).show();
                }
            }
        });
        LinearLayout.LayoutParams btnCopyParams = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1.0f);
        btnCopyParams.setMargins(4, 0, 0, 0);
        buttonRow.addView(btnCopyAddr, btnCopyParams);

        controlPanel.addView(buttonRow);
        root.addView(controlPanel);

        scrollView = new ScrollView(this);
        logView = new TextView(this);
        logView.setPadding(20, 16, 20, 16);
        logView.setTextSize(12);
        logView.setTypeface(Typeface.MONOSPACE);
        logView.setTextColor(Color.parseColor("#D4D4D4"));
        scrollView.addView(logView);

        LinearLayout.LayoutParams scrollParams = new LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT, 0, 1.0f
        );
        root.addView(scrollView, scrollParams);

        setContentView(root);

        if (BuildConfig.ENABLE_VPN_SERVICE) {
            appendLog("App started (Standard Mode: VpnService Global No-CA Fragment)");
            checkNotificationPermission();
            checkBatteryOptimizations();

            EchVpnService.setStatusListener((running, port) -> runOnUiThread(() -> {
                this.isRunning = running;
                this.currentPort = port;
                updateUIState(running, port);
            }));

            startProxy();
        } else {
            appendLog("App started (Lite Mode: Pure Local HTTP/SOCKS5 No-CA Proxy)");
            startProxy();
        }

        handler.postDelayed(this::updateLogs, 500);
    }

    private void updateUIState(boolean running, int port) {
        if (running && port > 0) {
            String modeStr = BuildConfig.ENABLE_VPN_SERVICE
                ? "VPN Global · HTTP/SOCKS5 127.0.0.1:" + port
                : "Local Proxy · HTTP/SOCKS5 127.0.0.1:" + port;
            statusView.setText("Status: Running (" + modeStr + ")");
            statusView.setTextColor(Color.parseColor("#4EC9B0"));
            btnToggle.setText(BuildConfig.ENABLE_VPN_SERVICE ? "Stop VPN" : "Stop Proxy");
            btnOpenBrowser.setEnabled(true);
            btnCopyAddr.setEnabled(true);
        } else {
            statusView.setText("Status: Stopped");
            statusView.setTextColor(Color.parseColor("#F44747"));
            btnToggle.setText(BuildConfig.ENABLE_VPN_SERVICE ? "Start VPN" : "Start Proxy");
            btnOpenBrowser.setEnabled(false);
            btnCopyAddr.setEnabled(false);
        }
    }

    private void startProxy() {
        if (BuildConfig.ENABLE_VPN_SERVICE) {
            Intent prepareIntent = VpnService.prepare(this);
            if (prepareIntent != null) {
                appendLog("Requesting Android VPN permission...");
                startActivityForResult(prepareIntent, REQ_VPN_PREPARE);
                return;
            }
            launchVpnService();
            return;
        }

        // Lite Mode: pure local HTTP + SOCKS5 mixed proxy with zero permissions
        new Thread(() -> {
            appendLog("Resolving bootstrap IP...");
            String bootstrapIP = resolveBootstrapIP();
            appendLog("Bootstrap IP: " + (bootstrapIP != null ? bootstrapIP : "null"));

            int port = GetProxyPort();
            if (port > 0) {
                runOnUiThread(() -> {
                    this.isRunning = true;
                    this.currentPort = port;
                    updateUIState(true, port);
                    appendLog("Local HTTP/SOCKS5 proxy already running on 127.0.0.1:" + port);
                });
                return;
            }

            appendLog("Starting local no-CA fragment proxy (HTTP + SOCKS5)...");
            int newPort = StartProxy(bootstrapIP);

            runOnUiThread(() -> {
                if (newPort > 0) {
                    this.isRunning = true;
                    this.currentPort = newPort;
                    updateUIState(true, newPort);
                    appendLog("Local HTTP/SOCKS5 proxy listening on 127.0.0.1:" + newPort);
                } else {
                    this.isRunning = false;
                    this.currentPort = 0;
                    updateUIState(false, 0);
                    appendLog("ERROR: Failed to start local proxy");
                }
            });
        }).start();
    }

    private void launchVpnService() {
        appendLog("Starting EchVpnService (System VPN + No-CA Fragment)...");
        Intent intent = new Intent(this, EchVpnService.class);
        intent.setAction(EchVpnService.ACTION_START);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            startForegroundService(intent);
        } else {
            startService(intent);
        }
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQ_VPN_PREPARE) {
            if (resultCode == RESULT_OK) {
                launchVpnService();
            } else {
                appendLog("VPN permission denied by user");
                updateUIState(false, 0);
            }
        }
    }

    private void stopProxy() {
        if (BuildConfig.ENABLE_VPN_SERVICE) {
            appendLog("Stopping EchVpnService...");
            Intent intent = new Intent(this, EchVpnService.class);
            intent.setAction(EchVpnService.ACTION_STOP);
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                startForegroundService(intent);
            } else {
                startService(intent);
            }
            return;
        }

        appendLog("Stopping local proxy...");
        new Thread(() -> {
            StopProxy();
            runOnUiThread(() -> {
                this.isRunning = false;
                this.currentPort = 0;
                updateUIState(false, 0);
                appendLog("Local proxy stopped");
            });
        }).start();
    }

    private String resolveBootstrapIP() {
        try {
            InetAddress[] addresses = InetAddress.getAllByName("moonchan.xyz");
            for (InetAddress addr : addresses) {
                String host = addr.getHostAddress();
                if (host != null && !host.contains(":")) {
                    return host;
                }
            }
        } catch (Exception ignored) {}
        return null;
    }

    private void checkBatteryOptimizations() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            try {
                PowerManager pm = (PowerManager) getSystemService(Context.POWER_SERVICE);
                if (pm != null && !pm.isIgnoringBatteryOptimizations(getPackageName())) {
                    appendLog("Prompting battery optimization exemption...");
                    Intent intent = new Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS);
                    intent.setData(Uri.parse("package:" + getPackageName()));
                    startActivity(intent);
                } else {
                    appendLog("Battery optimization exemption: Active");
                }
            } catch (Exception e) {
                appendLog("Battery optimization check: " + e.getMessage());
            }
        }
    }

    private void checkNotificationPermission() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            if (checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
                requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, 101);
            }
        }
    }

    private void updateLogs() {
        if (isFinishing() || isDestroyed()) return;
        String logs = GetLogs();
        if (logs != null && !logs.equals(logView.getText().toString())) {
            logView.setText(logs);
            scrollView.post(() -> scrollView.fullScroll(ScrollView.FOCUS_DOWN));
        }
        handler.postDelayed(this::updateLogs, 500);
    }

    private void appendLog(String msg) {
        handler.post(() -> {
            logView.append(msg + "\n");
            scrollView.post(() -> scrollView.fullScroll(ScrollView.FOCUS_DOWN));
        });
    }

    private void openBrowser(int port) {
        String url = "http://127.0.0.1:" + port + "/";
        appendLog("Opening local control panel: " + url);
        try {
            Intent intent = new Intent(Intent.ACTION_VIEW, Uri.parse(url));
            startActivity(intent);
        } catch (Exception e) {
            appendLog("ERROR: " + e.getMessage());
        }
    }

    @Override
    protected void onDestroy() {
        if (BuildConfig.ENABLE_VPN_SERVICE) {
            EchVpnService.setStatusListener(null);
        }
        super.onDestroy();
    }
}
