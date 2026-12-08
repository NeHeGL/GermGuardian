using System.Runtime.InteropServices;

namespace GermGuardianTray.UI;

/// <summary>
/// A small MessageBox lookalike with custom button labels ("Scan" / "Cancel" instead of the
/// native "Yes" / "No") - plain MessageBox can't relabel its buttons, and WinForms' TaskDialog,
/// which can, has no dark mode and would not match the dark title bar and DPI-scaled layout
/// this dialog shares with MainForm. End users found "Yes/No" against a
/// "click OK to start" message confusing, and generic "OK" is still meaningless out of context -
/// naming the action ("Scan") is clearer than either.
///
/// All layout is scaled manually against the owner's actual DPI - MainForm runs with
/// AutoScaleMode.None (see its constructor) and handles DPI itself rather than relying on
/// WinForms' Font-based auto-scale, which this dialog must match or its hardcoded pixel layout
/// comes out wrong at non-100% scaling (buttons misaligned, SystemIcons.Warning - which itself
/// returns a larger native bitmap at higher DPI - cropped inside a box sized for 96 DPI).
/// </summary>
internal static class ConfirmActionDialog
{
    [DllImport("dwmapi.dll")]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int attrValue, int attrSize);

    private const int DwmwaUseImmersiveDarkMode = 20;

    public static bool Show(
        IWin32Window? owner, string message, string title,
        string acceptText, string cancelText, bool darkTitleBar, MessageBoxIcon icon = MessageBoxIcon.Warning)
    {
        var dpi = owner is Control ownerControl ? ownerControl.DeviceDpi : 96;
        var scale = dpi / 96f;
        int S(int px) => (int)Math.Round(px * scale);

        using var form = new Form
        {
            Text = title,
            AutoScaleMode = AutoScaleMode.None,
            FormBorderStyle = FormBorderStyle.FixedDialog,
            StartPosition = FormStartPosition.CenterParent,
            MaximizeBox = false,
            MinimizeBox = false,
            ShowInTaskbar = false,
            ClientSize = new Size(S(420), S(140)),
            BackColor = Color.White,
            Font = SystemFonts.MessageBoxFont,
        };
        form.HandleCreated += (_, _) =>
        {
            var value = darkTitleBar ? 1 : 0;
            DwmSetWindowAttribute(form.Handle, DwmwaUseImmersiveDarkMode, ref value, sizeof(int));
        };

        // SystemIcons.* already return a DPI-appropriate native bitmap (e.g. 48x48 at 150%,
        // not a fixed 32x32) - size the box to whatever it actually is, with Zoom as a safety
        // net, instead of assuming 96-DPI dimensions and cropping.
        var iconBitmap = icon switch
        {
            MessageBoxIcon.Question => SystemIcons.Question,
            MessageBoxIcon.Information => SystemIcons.Information,
            MessageBoxIcon.Error => SystemIcons.Error,
            _ => SystemIcons.Warning,
        };
        var iconBox = new PictureBox
        {
            Image = iconBitmap.ToBitmap(),
            SizeMode = PictureBoxSizeMode.Zoom,
            Location = new Point(S(20), S(20)),
            Size = new Size(iconBitmap.Width, iconBitmap.Height),
        };

        var label = new Label
        {
            Text = message,
            ForeColor = Color.Black,
            AutoSize = false,
            Location = new Point(iconBox.Right + S(12), S(18)),
            Size = new Size(form.ClientSize.Width - iconBox.Right - S(12) - S(20), S(70)),
        };

        var buttonSize = new Size(S(90), S(28));
        var cancelButton = new Button
        {
            Text = cancelText,
            DialogResult = DialogResult.Cancel,
            Size = buttonSize,
            Location = new Point(form.ClientSize.Width - S(20) - buttonSize.Width, S(96)),
            UseVisualStyleBackColor = true,
        };
        var acceptButton = new Button
        {
            Text = acceptText,
            DialogResult = DialogResult.OK,
            Size = buttonSize,
            Location = new Point(cancelButton.Left - S(10) - buttonSize.Width, S(96)),
            UseVisualStyleBackColor = true,
        };

        form.Controls.Add(iconBox);
        form.Controls.Add(label);
        form.Controls.Add(acceptButton);
        form.Controls.Add(cancelButton);
        form.AcceptButton = acceptButton;
        form.CancelButton = cancelButton;

        return form.ShowDialog(owner) == DialogResult.OK;
    }
}
