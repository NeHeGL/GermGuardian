using GermGuardianTray.UI;

namespace GermGuardianTray;

public sealed class TrayApplicationContext : ApplicationContext
{
    private readonly NotifyIcon _trayIcon;
    private readonly MainForm _mainForm = new();

    public TrayApplicationContext()
    {
        var menu = new ContextMenuStrip();
        menu.Items.Add("Open", null, (_, _) => ShowMainForm());
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("Exit", null, (_, _) => ExitApplication());

        var appIcon = Icon.ExtractAssociatedIcon(Application.ExecutablePath) ?? SystemIcons.Application;
        _trayIcon = new NotifyIcon
        {
            Icon = appIcon,
            Text = "GermGuardian Tray",
            ContextMenuStrip = menu,
            Visible = true,
        };
        _mainForm.Icon = appIcon;
        // Left-click opens the app; right-click's ContextMenuStrip (Open/Exit) handles itself.
        _trayIcon.MouseClick += (_, e) =>
        {
            if (e.Button == MouseButtons.Left)
                ShowMainForm();
        };

        ShowMainForm();
    }

    private void ShowMainForm()
    {
        _mainForm.Show();
        _mainForm.WindowState = FormWindowState.Normal;
        _mainForm.Activate();
    }

    private void ExitApplication()
    {
        _trayIcon.Visible = false;
        _mainForm.PrepareExit();
        _mainForm.Close();
        Application.Exit();
    }
}
