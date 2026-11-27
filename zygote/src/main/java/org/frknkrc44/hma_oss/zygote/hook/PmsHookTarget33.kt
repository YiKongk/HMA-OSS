package org.frknkrc44.hma_oss.zygote.hook

import android.annotation.SuppressLint
import android.content.pm.PackageManager
import android.os.Binder
import android.os.Build
import android.os.Process
import androidx.annotation.RequiresApi
import com.v7878.unsafe.Reflection.getDeclaredMethod
import icu.nullptr.hidemyapplist.common.OSUtils
import org.frknkrc44.hma_oss.zygote.service.SystemServerHook
import org.frknkrc44.hma_oss.zygote.util.CollectionUtils.firstOrNullWithType
import org.frknkrc44.hma_oss.zygote.util.CollectionUtils.firstWithType
import org.frknkrc44.hma_oss.zygote.util.Logcat.logI
import org.frknkrc44.hma_oss.zygote.util.ServiceUtils.binderLocalScope
import org.frknkrc44.hma_oss.zygote.util.ServiceUtils.getPackageNameFromPackageSettings
import org.frknkrc44.hma_oss.zygote.util.ServiceUtils.getPackagesForUidLocal
import org.frknkrc44.hma_oss.zygote.util.ZLUtils.dumpArgs
import org.frknkrc44.hma_oss.zygote.util.ZLUtils.getArgument
import org.frknkrc44.hma_oss.zygote.util.ZygoteConstants.APPS_FILTER_IMPL_CLASS
import org.frknkrc44.hma_oss.zygote.util.ZygoteConstants.COMPUTER_CLASS
import org.frknkrc44.hma_oss.zygote.util.ZygoteConstants.COMPUTER_ENGINE_CLASS
import org.frknkrc44.hma_oss.zygote.util.ZygoteConstants.PERMISSION_MANAGER_SERVICE_CLASS
import java.lang.reflect.Method

@SuppressLint("PrivateApi")
@RequiresApi(Build.VERSION_CODES.TIRAMISU)
open class PmsHookTarget33 : PmsHookTargetBase() {
    override val TAG = "PmsHookTarget33"

    // Same as UserHandle.PER_USER_RANGE (hidden API): uid % range == appId
    private val PER_USER_RANGE = 100000

    protected open val getPackagesForUidMethod: Method by lazy {
        getDeclaredMethod(
            SystemServerHook.classLoader!!.loadClass(COMPUTER_CLASS),
            "getPackagesForUid",
            Int::class.java,
        )
    }

    @Suppress("UNCHECKED_CAST")
    override fun load() {
        logI(TAG) { "Load hook" }

        hooker.apply {
            // Samsung related fix
            if (OSUtils.isSamsung()) {
                hookAfter(
                    COMPUTER_ENGINE_CLASS,
                    "generatePackageInfo",
                ) { methodName, frame, returnValue ->
                    applyPackageHiding(
                        methodName,
                        returnValue,
                        { Binder.getCallingUid() },
                        { getPackageNameFromPackageSettings(frame.getArgument(1)) },
                        ::getPackagesForUidLocal,
                        null,
                    )
                }
            } else {
                hookBefore(
                    COMPUTER_ENGINE_CLASS,
                    "addPackageHoldingPermissions",
                ) { methodName, frame, returnValue ->
                    applyPackageHiding(
                        methodName,
                        returnValue,
                        { Binder.getCallingUid() },
                        { getPackageNameFromPackageSettings(frame.getArgument(2)) },
                        ::getPackagesForUidLocal,
                        null,
                    )
                }
            }

            hookAfter(
                COMPUTER_ENGINE_CLASS,
                "getPackageInfoInternal",
            ) { methodName, frame, returnValue ->
                val args = frame.dumpArgs()

                applyPackageHiding(
                    methodName,
                    returnValue,
                    { args.firstOrNullWithType() },
                    { args.firstOrNullWithType() },
                    ::getPackagesForUidLocal,
                    null,
                )
            }

            hookAfter(
                COMPUTER_ENGINE_CLASS,
                "getApplicationInfoInternal",
            ) { methodName, frame, returnValue ->
                val args = frame.dumpArgs()

                applyPackageHiding(
                    methodName,
                    returnValue,
                    { args.firstOrNullWithType() },
                    { args.firstOrNullWithType() },
                    ::getPackagesForUidLocal,
                    null,
                )
            }

            hookBefore(
                APPS_FILTER_IMPL_CLASS,
                "shouldFilterApplication",
            ) { methodName, frame, returnValue ->
                applyPackageHiding(
                    methodName,
                    returnValue,
                    { frame.getArgument(2) as? Int },
                    { getPackageNameFromPackageSettings(frame.getArgument(4)) },
                    { _, it ->
                        binderLocalScope {
                            getPackagesForUidMethod.invoke(frame.getArgument(1), it) as? Array<String>
                        }
                    },
                    true,
                )
            }

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.VANILLA_ICE_CREAM) {
                // ComputerEngine.checkUidPermission is a final one-liner, and AOT compilation
                // (speed-profile) inlines it into IPackageManagerBase.checkUidPermission, so a
                // hook on it is never reached from Binder calls. On Android 15+ the
                // IPackageManager, IPermissionManager and IActivityManager.checkPermission paths
                // all converge on the public PermissionManagerService.checkUidPermission, which
                // is reached through a virtual or Binder call and can be hooked reliably.
                hookBefore(
                    PERMISSION_MANAGER_SERVICE_CLASS,
                    "checkUidPermission",
                    3,
                ) { methodName, frame, returnValue ->
                    val callingUid = Binder.getCallingUid()
                    // Hot path: skip system callers and an app checking its own UID
                    if ((callingUid % PER_USER_RANGE) < Process.FIRST_APPLICATION_UID) return@hookBefore
                    // Argument 0 is `this`; signature is (int uid, String permName, int deviceId)
                    val uid = frame.getArgument(1) as? Int ?: return@hookBefore
                    if (uid == callingUid || (uid % PER_USER_RANGE) < Process.FIRST_APPLICATION_UID) return@hookBefore

                    applyPackageHiding(
                        methodName,
                        returnValue,
                        { callingUid },
                        { getPackagesForUidLocal(pms, uid).firstOrNull() },
                        ::getPackagesForUidLocal,
                        PackageManager.PERMISSION_DENIED
                    )
                }
            } else {
                hookBefore(
                    arrayOf(COMPUTER_ENGINE_CLASS, PERMISSION_MANAGER_SERVICE_CLASS),
                    arrayOf("checkUidPermission"),
                ) { methodName, frame, returnValue ->
                    val uid = frame.dumpArgs().firstWithType<Int>()

                    applyPackageHiding(
                        methodName,
                        returnValue,
                        { Binder.getCallingUid() },
                        { getPackagesForUidLocal(pms, uid).firstOrNull() },
                        ::getPackagesForUidLocal,
                        PackageManager.PERMISSION_DENIED
                    )
                }
            }
        }
    }
}
