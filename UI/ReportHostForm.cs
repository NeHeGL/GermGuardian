namespace GermGuardianTray.UI;

/// <summary>
/// Hosts an existing tab's controls in a separate window (no TabControl chrome).
/// On close, controls are moved back to the original TabPage.
/// </summary>
public sealed class ReportHostForm : Form
{
    private readonly TabPage _home;
    private readonly List<Control> _moved = [];

    public ReportHostForm(string title, TabPage source, Size? size = null)
    {
        _home = source;
        Text = title;
        StartPosition = FormStartPosition.CenterParent;
        var s = size ?? new Size(920, 720);
        Width = s.Width;
        Height = s.Height;
        MinimumSize = new Size(Math.Min(480, s.Width), Math.Min(320, s.Height));
        ShowInTaskbar = true;

        foreach (Control c in source.Controls.Cast<Control>().ToList())
        {
            source.Controls.Remove(c);
            Controls.Add(c);
            _moved.Add(c);
        }

        // Any hosted SplitContainer (e.g. Diagnostics' tree/log split) was tuned as a fixed
        // pixel SplitterDistance for its original, narrower home tab - re-center it to an even
        // 50/50 now that it's laid out at this window's actual (often much wider) size.
        Shown += (_, _) =>
        {
            foreach (var split in Controls.OfType<Control>().SelectMany(FindSplitContainers))
            {
                split.SplitterDistance = Math.Max(split.Panel1MinSize, split.Width / 2);
            }
            RestretchListViewColumns();
        };

        // A hosted ListView's own Resize event fires mid-reparent (before this window has
        // settled at its real, often much wider, size) and turned out unreliable for catching
        // up afterwards - especially for a list that stops getting fresh data pushed to it once
        // its source device is connected rather than merely advertised (see MainForm's
        // "Detected Guardian device(s)" list). Driving the re-stretch from this window's own
        // Resize instead is one clear signal, independent of whatever data-driven updates any
        // individual hosted list may or may not still be receiving.
        Resize += (_, _) => RestretchListViewColumns();

        FormClosed += (_, _) => Restore();
    }

    private void RestretchListViewColumns()
    {
        foreach (var lv in Controls.OfType<Control>().SelectMany(FindListViews))
        {
            MainForm.AutoSizeColumnsToContent(lv);
        }
    }

    private static IEnumerable<SplitContainer> FindSplitContainers(Control root)
    {
        if (root is SplitContainer sc) yield return sc;
        foreach (Control child in root.Controls)
        {
            foreach (var found in FindSplitContainers(child))
                yield return found;
        }
    }

    private static IEnumerable<ListView> FindListViews(Control root)
    {
        if (root is ListView lv) yield return lv;
        foreach (Control child in root.Controls)
        {
            foreach (var found in FindListViews(child))
                yield return found;
        }
    }

    private void Restore()
    {
        foreach (var c in _moved.ToList())
        {
            if (c.IsDisposed) continue;
            Controls.Remove(c);
            if (!_home.IsDisposed)
                _home.Controls.Add(c);
        }
        _moved.Clear();
    }
}
