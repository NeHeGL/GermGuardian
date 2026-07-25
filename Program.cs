namespace GermGuardianTray;

internal static class Program
{
    // Separate from session.log (which is per-MainForm-instance and rotates) - this is a
    // standalone, always-available sink for exceptions that occur before MainForm exists, on a
    // background thread, or that abort a handler before it reaches any try/catch. Previously
    // there was zero global exception handling at all: an unhandled exception anywhere just
    // showed .NET's generic ThreadExceptionDialog with no trail once dismissed - unusable for
    // diagnosing a bug that isn't reliably reproducible on demand.
    private static readonly string CrashLogPath = Path.Combine(AppContext.BaseDirectory, "crash.log");

    [STAThread]
    private static void Main()
    {
        Application.SetUnhandledExceptionMode(UnhandledExceptionMode.CatchException);
        Application.ThreadException += (_, e) => LogCrash(e.Exception);
        AppDomain.CurrentDomain.UnhandledException += (_, e) => LogCrash(e.ExceptionObject as Exception);

        ApplicationConfiguration.Initialize();
        Application.Run(new TrayApplicationContext());
    }

    private static void LogCrash(Exception? ex)
    {
        if (ex is null) return;
        try
        {
            File.AppendAllText(CrashLogPath,
                $"=== Unhandled exception {DateTime.Now:yyyy-MM-dd HH:mm:ss} ==={Environment.NewLine}{ex}{Environment.NewLine}{Environment.NewLine}");
        }
        catch
        {
            // Best-effort - never let crash logging itself crash the app.
        }
    }
}
