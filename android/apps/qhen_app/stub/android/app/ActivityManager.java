package android.app;

public class ActivityManager {
  public interface OnUidImportanceListener {
    void onUidImportance(int uid, int importance);
  }

  public static class RunningAppProcessInfo {
    public static final int IMPORTANCE_FOREGROUND = 100;
    public static final int IMPORTANCE_VISIBLE = 200;
    public static final int IMPORTANCE_GONE = 1000;
  }

  public void addOnUidImportanceListener(
      OnUidImportanceListener listener, int importanceCutpoint) {}

  public int getUidImportance(int uid) {
    return RunningAppProcessInfo.IMPORTANCE_GONE;
  }
}
