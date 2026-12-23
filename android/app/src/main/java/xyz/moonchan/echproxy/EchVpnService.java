package xyz.moonchan.echproxy;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.pm.ServiceInfo;
import android.net.ProxyInfo;
import android.net.VpnService;
import android.os.Build;
import android.os.ParcelFileDescriptor;
import android.os.PowerManager;
import android.system.Os;
import androidx.core.app.NotificationCompat;

/**
 * EchVpnService (Standard / VPN Flavor):
 * 在无需 Root、无需安装系统 CA 证书的前提下，拉起本机 Go 免 MITM 分片代理
 * (127.0.0.1:<port> HTTP + SOCKS5)，并通过 Android VpnService 挂载系统级代理与后台保活。
 */
public class EchVpnService extends VpnService {
    public static final String ACTION_START = "xyz.moonchan.echproxy.VPN_START";
    public static final String ACTION_STOP = "xyz.moonchan.echproxy.VPN_STOP";
    public static final String CHANNEL_ID = "ech_proxy_vpn_channel";
    public static final int NOTIFICATION_ID = 1002;

    private static volatile boolean vpnRunning = false;
    private static volatile int vpnProxyPort = 0;

    private ParcelFileDescriptor tunInterface;
    private PowerManager.WakeLock wakeLock;

    public interface StatusListener {
        void onStatusChanged(boolean running, int port);
    }

    private static StatusListener statusListener;

    static {
        try {
            System.loadLibrary("jni-wrapper");
        } catch (Throwable ignored) {}
    }

    public static void setStatusListener(StatusListener listener) {
        statusListener = listener;
        if (listener != null) {
            listener.onStatusChanged(vpnRunning, vpnProxyPort);
        }
    }

    public static boolean isVpnRunning() {
        return vpnRunning;
    }

    public static int getVpnProxyPort() {
        return vpnProxyPort;
    }

    @Override
    public void onCreate() {
        super.onCreate();
        try {
            Os.setenv("ECH_PROXY_DATA_DIR", getFilesDir().getAbsolutePath(), true);
        } catch (Throwable ignored) {}
        createNotificationChannel();
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        createNotificationChannel();
        startForegroundCompat(buildNotification("Starting ECH Proxy VPN...", 0));

        if (intent != null && ACTION_STOP.equals(intent.getAction())) {
            stopVpnInternal();
            return START_NOT_STICKY;
        }

        startVpnInternal();
        return START_STICKY;
    }

    private void startForegroundCompat(Notification notification) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            startForeground(NOTIFICATION_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC);
        } else {
            startForeground(NOTIFICATION_ID, notification);
        }
    }

    private synchronized void acquireWakeLock(boolean acquire) {
        try {
            if (acquire) {
                if (wakeLock == null) {
                    PowerManager pm = (PowerManager) getSystemService(Context.POWER_SERVICE);
                    if (pm != null) {
                        wakeLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "echproxy:vpn_wakelock");
                        wakeLock.setReferenceCounted(false);
                    }
                }
                if (wakeLock != null && !wakeLock.isHeld()) {
                    wakeLock.acquire();
                }
            } else if (wakeLock != null && wakeLock.isHeld()) {
                wakeLock.release();
            }
        } catch (Exception ignored) {}
    }

    private synchronized void startVpnInternal() {
        acquireWakeLock(true);
        new Thread(() -> {
            int port = MainActivity.GetProxyPort();
            if (port <= 0) {
                String bootstrapIP = ProxyService.resolveBootstrapIP();
                port = MainActivity.StartProxy(bootstrapIP);
            }
            if (port <= 0) {
                vpnRunning = false;
                vpnProxyPort = 0;
                updateNotification("Failed to start local proxy core", 0);
                notifyStatus(false, 0);
                return;
            }

            if (establishVpnTunnel(port)) {
                vpnRunning = true;
                vpnProxyPort = port;
                updateNotification("VPN Active · HTTP/SOCKS5 127.0.0.1:" + port, port);
                notifyStatus(true, port);
            } else {
                vpnRunning = false;
                vpnProxyPort = port;
                updateNotification("Proxy running (127.0.0.1:" + port + "), VPN interface unavailable", port);
                notifyStatus(true, port);
            }
        }).start();
    }

    private synchronized boolean establishVpnTunnel(int port) {
        closeTun();
        try {
            Builder builder = new Builder();
            builder.setSession("ECH Proxy (No-CA Fragment)");
            builder.setMtu(1500);
            builder.addAddress("10.88.0.2", 32);
            try {
                builder.addDisallowedApplication(getPackageName());
            } catch (PackageManager.NameNotFoundException ignored) {}

            // Android 10+ (API 29+) 支持为 VPN 会话直接绑定本机 HTTP 代理，无需 Root 或额外安装证书
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                builder.setHttpProxy(ProxyInfo.buildDirectProxy("127.0.0.1", port));
            }
            tunInterface = builder.establish();
            return tunInterface != null;
        } catch (Exception ignored) {
            return false;
        }
    }

    private synchronized void stopVpnInternal() {
        acquireWakeLock(false);
        closeTun();
        new Thread(() -> {
            MainActivity.StopProxy();
            vpnRunning = false;
            vpnProxyPort = 0;
            notifyStatus(false, 0);
            stopForeground(true);
            stopSelf();
        }).start();
    }

    private synchronized void closeTun() {
        if (tunInterface != null) {
            try {
                tunInterface.close();
            } catch (Exception ignored) {}
            tunInterface = null;
        }
    }

    private void updateNotification(String text, int port) {
        NotificationManager nm = (NotificationManager) getSystemService(Context.NOTIFICATION_SERVICE);
        if (nm != null) {
            nm.notify(NOTIFICATION_ID, buildNotification(text, port));
        }
    }

    private Notification buildNotification(String text, int port) {
        int flags = PendingIntent.FLAG_UPDATE_CURRENT;
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            flags |= PendingIntent.FLAG_IMMUTABLE;
        }
        Intent notifyIntent = new Intent(this, MainActivity.class);
        notifyIntent.setFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP);
        PendingIntent contentPendingIntent = PendingIntent.getActivity(this, 0, notifyIntent, flags);

        NotificationCompat.Builder builder = new NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle("ECH Proxy VPN")
            .setContentText(text)
            .setSmallIcon(R.mipmap.ic_launcher)
            .setOngoing(true)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .setContentIntent(contentPendingIntent);

        Intent stopIntent = new Intent(this, EchVpnService.class);
        stopIntent.setAction(ACTION_STOP);
        PendingIntent stopPendingIntent = PendingIntent.getService(this, 1, stopIntent, flags);
        builder.addAction(android.R.drawable.ic_menu_close_clear_cancel, "Stop", stopPendingIntent);

        return builder.build();
    }

    private void createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            NotificationChannel channel = new NotificationChannel(
                CHANNEL_ID,
                "ECH Proxy VPN Service",
                NotificationManager.IMPORTANCE_LOW
            );
            channel.setDescription("System VPN proxy mode without CA certificate");
            channel.setShowBadge(false);
            NotificationManager nm = getSystemService(NotificationManager.class);
            if (nm != null) {
                nm.createNotificationChannel(channel);
            }
        }
    }

    private void notifyStatus(boolean running, int port) {
        StatusListener l = statusListener;
        if (l != null) {
            l.onStatusChanged(running, port);
        }
    }

    @Override
    public void onRevoke() {
        stopVpnInternal();
        super.onRevoke();
    }

    @Override
    public void onDestroy() {
        closeTun();
        acquireWakeLock(false);
        super.onDestroy();
    }
}
