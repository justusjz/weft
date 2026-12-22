package dev.nefario.weft

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.Handler
import android.os.Looper
import android.util.Log
import kotlin.concurrent.thread

/**
 * Takes an enrollment thread's events (see [Weft.event]), on a thread of
 * its own, until the enrollment thread ends: stores each new state, keeps
 * notices and shows them, and tells the user to sign in again. Runs in the
 * VPN service's process, which owns all enrollment threads. [onState] and
 * [onEnd] run on the main thread.
 */
class EventLoop(
    private val context: Context,
    private val profile: String,
    private val name: String,
    private val handle: Long,
    private val onState: (String) -> Unit,
    private val onEnd: () -> Unit,
) {
    private val main = Handler(Looper.getMainLooper())

    init {
        thread(name = "weft-events") {
            val profiles = Profiles(context)
            while (true) {
                val event = Weft.event(handle) ?: break
                when (event.kind) {
                    Event.STORE -> {
                        val state = event.state!!
                        val error = try {
                            profiles.writeState(profile, state)
                            null
                        } catch (e: Exception) {
                            Log.e(TAG, "can't store the enrollment's state", e)
                            e.message ?: e.toString()
                        }
                        Weft.stored(handle, error)
                        if (error == null) main.post { onState(state) }
                    }
                    Event.NOTICE -> {
                        val notice = Notice(event.id, event.time, event.text.orEmpty())
                        if (profiles.addNotice(profile, notice)) {
                            Notifications.notice(context, name, notice)
                        }
                    }
                    Event.REAUTH -> {
                        profiles.setReauth(profile, true)
                        Notifications.reauth(context, name)
                    }
                }
            }
            main.post(onEnd)
        }
    }

    private companion object {
        const val TAG = "weft"
    }
}

/** The notifications about enrollments: notices, and signing in again. */
object Notifications {
    private const val NOTICES = "notices"
    private const val ACCOUNT = "account"
    /** Notices get IDs from here on; the VPN's is 1. */
    private const val FIRST_NOTICE = 100
    private const val REAUTH = 2
    private const val OFFERS = 3

    private fun manager(context: Context): NotificationManager {
        val manager = context.getSystemService(NotificationManager::class.java)
        manager.createNotificationChannel(
            NotificationChannel(
                NOTICES, context.getString(R.string.channel_notices), NotificationManager.IMPORTANCE_DEFAULT,
            ),
        )
        manager.createNotificationChannel(
            NotificationChannel(
                ACCOUNT, context.getString(R.string.channel_account), NotificationManager.IMPORTANCE_HIGH,
            ),
        )
        return manager
    }

    private fun openApp(context: Context): PendingIntent =
        PendingIntent.getActivity(context, 0, Intent(context, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE)

    fun notice(context: Context, profile: String, notice: Notice) {
        val notification = Notification.Builder(context, NOTICES)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle(profile)
            .setContentText(notice.text)
            .setStyle(Notification.BigTextStyle().bigText(notice.text))
            .setWhen(notice.time * 1000)
            .setShowWhen(true)
            .setContentIntent(openApp(context))
            .setAutoCancel(true)
            .build()
        manager(context).notify(FIRST_NOTICE + (notice.id % 1000).toInt(), notification)
    }

    fun reauth(context: Context, profile: String) {
        val notification = Notification.Builder(context, ACCOUNT)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle(context.getString(R.string.reauth_title, profile))
            .setContentText(context.getString(R.string.reauth_text))
            .setStyle(Notification.BigTextStyle().bigText(context.getString(R.string.reauth_text)))
            .setContentIntent(openApp(context))
            .setAutoCancel(true)
            .build()
        manager(context).notify(REAUTH, notification)
    }

    /** The network offers new routes or DNS zones, which wait for the user to decide on them. */
    fun offers(context: Context, profile: String) {
        val text = context.getString(R.string.offers_new_text)
        val notification = Notification.Builder(context, NOTICES)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle(context.getString(R.string.offers_new_title, profile))
            .setContentText(text)
            .setStyle(Notification.BigTextStyle().bigText(text))
            .setContentIntent(openApp(context))
            .setAutoCancel(true)
            .build()
        manager(context).notify(OFFERS, notification)
    }

    fun signedIn(context: Context) {
        context.getSystemService(NotificationManager::class.java).cancel(REAUTH)
    }
}
