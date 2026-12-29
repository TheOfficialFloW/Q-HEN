package android.os;

/** Compile-time stub for hidden platform SystemProperties API. */
public final class SystemProperties {
  private SystemProperties() {}

  public static String get(String key, String def) {
    return def;
  }

  public static void set(String key, String val) {}
}
