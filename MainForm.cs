using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Reflection;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace NutriculaInstaller
{
    // ConfuserEx "ctrl flow" is excluded here (ApplyToMembers = true, so it
    // covers every method on this class, including BuildUi/BuildHeader/
    // BuildFooter/LayoutCredentialsFields/BuildSplashOverlay/InitializeForm,
    // all of which run synchronously from the constructor below, before
    // Application.Run ever paints the window). "ctrl flow" rewrites a
    // method's IL into an opaque-predicate switch/state-machine, and on
    // large, straight-line, auto-generated-style UI-construction methods
    // like these (the hand-built equivalent of WinForms' InitializeComponent)
    // that produces a dramatically larger method body for the JIT to compile
    // on first call - which is exactly what was measured as "the installer
    // window itself takes forever to appear" once ConfuserEx was added, with
    // everything else (file size, antivirus, MachineId.dll) ruled out.
    // There is nothing security-sensitive in this class (it only lays out
    // buttons, labels and colors) - the real license/crypto/machine-id logic
    // lives in InstallerService.cs, CryptoService.cs and MachineIdService.cs,
    // none of which are touched by this exclusion, so "ctrl flow" keeps
    // protecting what actually needs it.
    //
    // NOTE on syntax: Exclude must be false (never true) whenever Feature is
    // set - ConfuserEx's own ObfAttrMarker throws "Feature property cannot
    // be set when Exclude is true" otherwise (confirmed against a real run).
    // A leading "-" in Feature is how ConfuserEx turns OFF one named
    // protection while leaving every other protection from the active
    // preset/rule in place - Exclude=true instead would mean "exclude from
    // every protection", which is not what is wanted here.
    [Obfuscation(Exclude = false, Feature = "-ctrl flow", ApplyToMembers = true)]
    public sealed class MainForm : Form
    {
        private const int PageWidth = 696; // ClientSize.Width (760) minus contentHost's left+right padding (32+32)

        // The window's designed/full ClientSize.Height (2026 hardening: the actual
        // ClientSize set in InitializeForm may be CLAMPED shorter than this on a
        // screen too short to fit it - see InitializeForm's own comment). Every page's
        // own fixed content height is still computed from this constant, never from the
        // live (possibly clamped) ClientSize, so a page's controls keep their original
        // designed positions and are reached via contentHost's scrollbar on a clamped
        // window instead of ever being resized, overlapped or cut off.
        private const int DesignClientHeight = 664;

        /// <summary>The fixed height every page is built at - the space between the header and
        /// footer, minus contentHost's own top/bottom padding, at the full DESIGN window height
        /// (never the live, possibly-clamped ClientSize.Height - see DesignClientHeight above).</summary>
        private int PageContentHeight => DesignClientHeight - header.Height - footer.Height - contentHost.Padding.Top - contentHost.Padding.Bottom;

        private readonly InstallerService installer = new InstallerService();
        private readonly CancellationTokenSource cts = new CancellationTokenSource();

        // Pages
        private Panel header;
        private Panel contentHost;
        private Panel pageSelect;
        private Panel pageCredentials;
        private Panel pageProgress;
        private Panel footer;

        // Startup splash overlay (2026 UX fix) - covers the whole client
        // area the instant this window appears, before the self-integrity
        // and MetaTrader checks have run, so there is never a gap where the
        // window is open but shows nothing. See BuildSplashOverlay,
        // RunStartupChecks and FinishStartupChecks.
        private Panel splashOverlay;
        private CircularSpinner splashSpinner;
        private Label splashCaption;

        // Select page
        private OptionTile freeTile;
        private OptionTile premiumTile;
        private OptionTile transferTile;

        // Credentials page
        private Label credTitleLabel;
        private Label credSubtitleLabel;
        private Panel credentialsCard;
        private TextBox emailBox;
        private TextBox purchaseKeyBox;
        private TextBox transferKeyBox;
        private Label transferCaption;
        private Panel transferFieldWrap;
        private Label helperLabel;
        private MaterialButton backButton;
        private MaterialButton installButton;

        private const int CredentialsCardHeightBase = 210;   // Free/Premium: unchanged from before
        private const int CredentialsCardHeightTransfer = 300; // Transfer: room for the extra field

        // Fixed position/size for the promo image (installerpic.jpg), shown on the select
        // page and the credentials page in Premium mode only (hidden during/after install,
        // and in Transfer mode where this space is used for the extra field instead).
        private const int PromoImageY = 366;
        private const int PromoImageHeight = 88;
        private PictureBox credentialsPromoImage;

        // Progress page
        private Panel runningPanel;
        private Panel resultPanel;
        private IndeterminateBar progressBar;
        private Label progressStatusLabel;
        private Label subStatusLabel;
        private ResultBadge resultBadge;
        private RichTextBox resultMessageLabel;
        private Label resultSummaryLabel;
        private MaterialButton finishButton;
        private MaterialButton tryAgainButton;

        // Footer links
        private MaterialButton guideButton;
        private MaterialButton buyButton;
        private MaterialButton uninstallButton;

        private bool running;
        private bool lastResultSuccess;
        private InstallMode selectedMode = InstallMode.Free;

        // 2026 UX fix: set while the progress page is showing an uninstall
        // rather than an install, so ShowResult/LayoutResultButtons can hide
        // the install-only "MT4: x | MT5: y case(s) found" summary line
        // (meaningless for an uninstall) and so a "Try Again" after a failed
        // uninstall retries the uninstall instead of the install flow - see
        // OnUninstallTapped, ShowResult, and OnTryAgainTapped.
        private bool isUninstallRun;

#if NET6_0_OR_GREATER
        // True only while UiScale.ScaleTree runs at startup (Mac/Linux build).
        private bool scalingLayout;
#endif

        private static readonly Color Brand = UiHelpers.BrandColor;

        public MainForm()
        {
            InitializeForm();
            BuildUi();
#if NET6_0_OR_GREATER
            // Mac/Linux build only: everything above was laid out in 96-dpi design
            // pixels; scale that geometry to the real DPI once, now that it is built
            // (see UiScale). Does nothing at 96 dpi, and does not exist on Windows.
            scalingLayout = true;
            try { UiScale.ScaleTree(this); }
            finally { scalingLayout = false; }
            FitPagesToContentHost();
#endif
            ShowPage(pageSelect);
            BuildSplashOverlay();
            RefreshUninstallButtonVisibilityAsync();

            // Fires once, the first time this window actually becomes
            // visible on screen - exactly the moment the splash has
            // something to cover up, so the startup checks never run before
            // there is something painted for them to run behind.
            Shown += delegate { RunStartupChecks(); };
        }

#if NET6_0_OR_GREATER
        /// <summary>
        /// Mac/Linux build only. After every piece (header, footer, padding, pages) has been
        /// scaled and rounded on its own, their sum can differ from the scaled window height
        /// by a pixel or two at non-integer scale factors (e.g. 125%), which would make
        /// contentHost show a scrollbar nobody asked for. So the page height is recomputed
        /// here from the REAL scaled header/footer/padding at the full design window height -
        /// exactly the space contentHost has on a normal screen - so rounding can never leave
        /// a leftover. On a short screen (clamped window) the pages stay taller than
        /// contentHost, so the intended scrollbar still appears there.
        /// </summary>
        private void FitPagesToContentHost()
        {
            if (UiScale.Factor == 1f) return;

            int pageHeight = UiScale.S(DesignClientHeight) - header.Height - footer.Height
                - contentHost.Padding.Top - contentHost.Padding.Bottom;
            if (pageHeight <= 0) return;

            pageSelect.Height = pageHeight;
            pageCredentials.Height = pageHeight;
            pageProgress.Height = pageHeight;
        }
#endif

        // =====================================================================
        // Startup splash overlay + the checks it covers (2026 UX fix - see
        // the field comment above). Everything happens inside this ONE
        // window/ONE form instance: no second window is ever created, and
        // the client size never changes - the overlay is just the top
        // z-order panel over the exact same client area the real wizard
        // pages already occupy, swapped out once the checks finish.
        // =====================================================================

        private void BuildSplashOverlay()
        {
            splashOverlay = new Panel
            {
                BackColor = UiHelpers.Background,
                Bounds = new Rectangle(Point.Empty, ClientSize)
            };
            Controls.Add(splashOverlay);
            splashOverlay.BringToFront();

            // Built AFTER UiScale.ScaleTree, so everything here is in real pixels.
            splashSpinner = new CircularSpinner { Size = UiScale.S(new Size(48, 48)) };
            splashOverlay.Controls.Add(splashSpinner);

            splashCaption = new Label
            {
                AutoSize = true,
                Text = "Loading Nutricula Installer...",
                Font = UiHelpers.UiFont(9.5f),
                ForeColor = Color.FromArgb(190, 190, 190), // deliberately faint - just a quiet "please wait"
                BackColor = Color.Transparent
            };
            splashOverlay.Controls.Add(splashCaption);

            splashSpinner.Location = new Point(
                (splashOverlay.Width - splashSpinner.Width) / 2,
                (splashOverlay.Height - splashSpinner.Height) / 2 - UiScale.S(14));
            splashCaption.Location = new Point(
                (splashOverlay.Width - splashCaption.Width) / 2,
                splashSpinner.Bottom + UiScale.S(14));

            splashSpinner.StartSpinning();

            // The overlay covering the full client area and sitting on top
            // already blocks every click from reaching anything beneath it;
            // disabling the three real top-level panels as well additionally
            // keeps keyboard focus/Tab from ever landing on a control the
            // person cannot see while the splash is up.
            header.Enabled = false;
            contentHost.Enabled = false;
            footer.Enabled = false;
        }

        private void HideSplashOverlay()
        {
            if (splashOverlay == null) return;

            splashSpinner.StopSpinning();
            header.Enabled = true;
            contentHost.Enabled = true;
            footer.Enabled = true;

            Controls.Remove(splashOverlay);
            splashOverlay.Dispose();
            splashOverlay = null;
        }

        /// <summary>
        /// Runs the self-integrity signature check and (if that passes) the
        /// MetaTrader-running scan on a background thread, so the splash's
        /// spinner keeps animating smoothly the whole time (this window's UI
        /// thread is never blocked by either check). EnsureMetaTraderClosed
        /// may show its own Retry/Cancel MessageBox from this thread if
        /// MetaTrader turns out to be running - a plain MessageBox doesn't
        /// need to run on the specific thread that owns a given Form, only
        /// on an STA thread, which is why the worker is explicitly marked
        /// STA below.
        /// </summary>
        private void RunStartupChecks()
        {
            Thread worker = new Thread(delegate ()
            {
                string failureReason;
                bool integrityOk = SelfIntegrityCheck.Verify(out failureReason);
                bool metaTraderOk = true;
                if (integrityOk)
                {
                    metaTraderOk = Program.EnsureMetaTraderClosed("be installed");
                }

                try
                {
                    BeginInvoke(new Action(delegate { FinishStartupChecks(integrityOk, failureReason, metaTraderOk); }));
                }
                catch (ObjectDisposedException) { /* window closed while the checks were still running */ }
                catch (InvalidOperationException) { /* same - handle not created/already torn down */ }
            });
            worker.IsBackground = true;
            worker.SetApartmentState(ApartmentState.STA);
            worker.Start();
        }

        /// <summary>
        /// Back on the UI thread with both checks' results. Mirrors exactly
        /// what Program.Main used to do before either check ever had a
        /// window to run behind: a failed integrity check or a MetaTrader
        /// that the person chose not to close both still end with nothing
        /// proceeding - the only difference is this window was already open
        /// (showing the splash) for that brief moment, instead of no window
        /// ever existing at all.
        /// </summary>
        private void FinishStartupChecks(bool integrityOk, string failureReason, bool metaTraderOk)
        {
            Program.SelfIntegrityVerified = integrityOk;
            Program.SelfIntegrityFailureReason = failureReason;

            if (!integrityOk)
            {
                // Deliberately generic wording, regardless of the specific
                // internal failureReason (missing trailer, bad magic bytes,
                // or a real signature mismatch - see SelfIntegrityCheck.cs)
                // - the person is never told anything about a "signature" at
                // all. From their side this must look and read exactly like
                // an ordinary corrupted/incomplete download, with one clear
                // fix: get a fresh copy from the official site.
                MessageBox.Show(
                    this,
                    "This installer file appears to be corrupted or damaged and cannot be used.\n\n" +
                        "Please download a fresh copy of the Nutricula installer from the official " +
                        "Nutricula website: www.Nutricula.Trade",
                    "Nutricula",
                    MessageBoxButtons.OK,
                    MessageBoxIcon.Error);
                Close();
                return;
            }

            if (!metaTraderOk)
            {
                // The person chose Cancel on EnsureMetaTraderClosed's own
                // Retry/Cancel dialog. Nothing has been changed - just close,
                // same end result as before this window ever opened at all.
                Close();
                return;
            }

            HideSplashOverlay();
        }

        /// <summary>
        /// Runs UninstallService.AnyTraceFound() in the background (it
        /// touches the service list, running processes, the registry, and
        /// every MetaTrader terminal on the machine, so it must never block
        /// the window from opening) and shows/hides the footer's
        /// "Uninstall Nutricula" button with the result. Silent either way -
        /// this is a look-and-decide step, not something the person needs
        /// to be told is happening.
        /// </summary>
        private async void RefreshUninstallButtonVisibilityAsync()
        {
            bool found;
            try { found = await Task.Run(() => UninstallService.AnyTraceFound()); }
            catch { found = false; }

            if (!IsDisposed && uninstallButton != null) uninstallButton.Visible = found;
        }

        private void OnUninstallTapped()
        {
            if (running) return;

            DialogResult confirm = MessageBox.Show(
                this,
                "This will completely remove Nutricula EA, including your license, from this computer. Continue?",
                "Uninstall Nutricula EA",
                MessageBoxButtons.YesNo,
                MessageBoxIcon.Warning);
            if (confirm != DialogResult.Yes) return;

            // 2026 UX fix: this used to launch a second, invisible process
            // ("/uninstall /skipconfirm", handled entirely by plain
            // MessageBoxes in Program.RunUninstallFlow) and close this
            // window immediately - so the person saw the confirm dialog,
            // then this whole window vanished looking "done", and only
            // several seconds later did a MessageBox pop up out of nowhere
            // announcing the uninstall had actually finished. Now this runs
            // in-process, on the SAME progress page the install flow already
            // uses, so the window stays open and visibly working the entire
            // time, exactly like a normal install.
            //
            // Same MetaTrader-closed gate the install path and the external
            // "/uninstall" command-line path both use - MetaTrader keeps
            // Nutricula's DLLs locked while it's running, so uninstall would
            // leave files behind. Program.EnsureMetaTraderClosed already
            // shows its own Retry/Cancel dialog if needed.
            if (!Program.EnsureMetaTraderClosed("be removed")) return;

            StartUninstall();
        }

        private void StartUninstall()
        {
            isUninstallRun = true;
            ShowPage(pageProgress);
            runningPanel.Visible = true;
            resultPanel.Visible = false;
            progressStatusLabel.Text = "Uninstalling Nutricula...";
            subStatusLabel.Text = string.Empty;
            subStatusLabel.Visible = false;
            progressBar.StartAnimating();
            _ = RunUninstallAsync();
        }

        private async Task RunUninstallAsync()
        {
            running = true;

            try
            {
                UninstallService.UninstallOutcome outcome =
                    await Task.Run(() => UninstallService.PerformUninstall());

                // Must happen before this window is closed/the process exits
                // (same ordering the old external flow used) - finishes
                // deleting Uninstall.exe and its folder once this process has
                // released the lock on its own running .exe. A no-op when
                // PendingSelfDeleteDirectory is null (the common case - not
                // launched from inside the install directory).
                UninstallService.ScheduleSelfDelete(outcome.PendingSelfDeleteDirectory);

                string summary = "Nutricula EA has been uninstalled.";
                if (outcome.Warnings.Count > 0)
                {
                    summary += "\n\nSome items could not be fully removed:\n- " + string.Join("\n- ", outcome.Warnings);
                }

                // Treated as success regardless of minor warnings, matching
                // the old flow exactly: that always showed a single OK
                // button with the warnings listed in the body text, never a
                // "Try Again" failure state, for the same reason - a locked
                // leftover file or two is not something retrying fixes on
                // its own, and the removal that matters (the license, the
                // Broker, the registry entry) already happened.
                ShowResult(true, summary, 0, 0);
            }
            catch (Exception ex)
            {
                ShowResult(false, "The uninstall could not be completed: " + ex.Message, 0, 0);
            }
            finally
            {
                running = false;
            }
        }

        public static void NotifyUnhandledException(Exception ex)
        {
            // The main form handles its own exceptions. This hook intentionally does not open a second window.
        }

        protected override void OnFormClosed(FormClosedEventArgs e)
        {
            cts.Cancel();
            cts.Dispose();
            base.OnFormClosed(e);
        }

        private void InitializeForm()
        {
            // Must be set before anything else. This codebase positions every control with
            // hardcoded literal pixel values; without this, WinForms' default Font-based
            // auto-scaling silently rescales all of them at runtime based on the system's
            // font/DPI settings, which is what was causing controls to overflow past the
            // window edge regardless of the actual pixel math in this file.
            AutoScaleMode = AutoScaleMode.None;

            Text = "Nutricula Expert Advisor Installer";
            StartPosition = FormStartPosition.CenterScreen;

            // Screen-aware height clamp (2026 hardening). On any normal-height screen
            // this is a no-op: clampedClientHeight comes out exactly equal to
            // DesignClientHeight (664), so ClientSize ends up 760x664 exactly as
            // before - zero visible difference. It only ever does something on a
            // screen too short to fit that (e.g. a 13" 1366x768 laptop, where the
            // taskbar alone already eats a chunk of the 768px): there, we clamp to
            // the WorkingArea (screen bounds minus the Windows taskbar) minus a fixed
            // allowance for this window's own title bar + border chrome (neither of
            // which is part of ClientSize) plus a little breathing room, so the whole
            // window - chrome included - still fits on screen with the bottom
            // buttons reachable. contentHost's own AutoScroll (see BuildUi) plus
            // every page's unchanged, fixed DesignClientHeight-based layout (see
            // PageContentHeight) are what make the shorter window still able to
            // reach every control: the gap becomes a scrollbar instead of anything
            // being pushed off-screen. FormBorderStyle stays FixedSingle below, and
            // MinimumSize is kept equal to this same clamped ClientSize, so the user
            // still cannot drag-resize the window at all - only this one-time,
            // startup-computed size changes on a short screen.
            const int DesignClientWidth = 760;
            const int ChromeAndMarginAllowance = 90; // title bar + borders + breathing room
            const int MinUsableClientHeight = 360; // never clamp below a height that would itself hide the footer
            int workingAreaHeight = UiScale.L(Screen.PrimaryScreen.WorkingArea.Height); // design (96-dpi) pixels
            int clampedClientHeight = Math.Min(DesignClientHeight, Math.Max(MinUsableClientHeight, workingAreaHeight - ChromeAndMarginAllowance));

            ClientSize = UiScale.S(new Size(DesignClientWidth, clampedClientHeight));
            MinimumSize = UiScale.S(new Size(DesignClientWidth, clampedClientHeight));
            BackColor = UiHelpers.Background;
            Font = new Font("Segoe UI", 9f);
            FormBorderStyle = FormBorderStyle.FixedSingle;
            MaximizeBox = false;
            DoubleBuffered = true;
            Icon = TryLoadIcon();
        }

        private static Icon cachedAppIcon;

        private Icon TryLoadIcon()
        {
            if (cachedAppIcon != null)
                return cachedAppIcon;

            // Primary: extract the icon that is already embedded in this executable
            // (set via <ApplicationIcon>icon.ico</ApplicationIcon> in the .csproj).
            // This works no matter what the process's current working directory is,
            // unlike a relative File.Exists("icon.ico") check.
            try
            {
#if NET6_0_OR_GREATER
                // Single-file build (Mac/Linux flavour): ask the process for
                // its own exe path directly rather than depending on how
                // Application.ExecutablePath resolves it for a bundled exe.
                Icon extracted = Icon.ExtractAssociatedIcon(Environment.ProcessPath);
#else
                Icon extracted = Icon.ExtractAssociatedIcon(Application.ExecutablePath);
#endif
                if (extracted != null)
                {
                    cachedAppIcon = extracted;
                    return cachedAppIcon;
                }
            }
            catch { }

            // Fallback: an icon.ico file sitting next to the executable.
            try
            {
                string besideExe = System.IO.Path.Combine(
                    System.IO.Path.GetDirectoryName(Application.ExecutablePath) ?? string.Empty, "icon.ico");
                if (System.IO.File.Exists(besideExe))
                {
                    cachedAppIcon = new Icon(besideExe);
                    return cachedAppIcon;
                }
                if (System.IO.File.Exists("icon.ico"))
                {
                    cachedAppIcon = new Icon("icon.ico");
                    return cachedAppIcon;
                }
            }
            catch { }

            cachedAppIcon = SystemIcons.Application;
            return cachedAppIcon;
        }

        // =====================================================================
        // UI construction
        // =====================================================================
        private void BuildUi()
        {
            BuildHeader();

            // AutoScroll (2026 hardening): a plain-vanilla no-op on every normal-height
            // screen, since each page's own fixed height (PageContentHeight, computed from
            // the full DESIGN window height) exactly fills contentHost's own height there,
            // leaving nothing to scroll. It only ever does something on a screen too short
            // to fit the window at its full designed height (InitializeForm clamps
            // ClientSize.Height down for exactly that case) - then contentHost itself is
            // shorter than the page it hosts, and this is what turns that gap into a
            // reachable scrollbar instead of the page's bottom controls (Install, Back,
            // Finish, Try Again) silently being pushed below the visible area with no way
            // to reach them.
            contentHost = new Panel { Dock = DockStyle.Fill, Padding = new Padding(32, 26, 32, 20), BackColor = UiHelpers.Background, AutoScroll = true };
            Controls.Add(contentHost);
            contentHost.BringToFront();

            BuildFooter();

            pageSelect = BuildSelectPage();
            pageCredentials = BuildCredentialsPage();
            pageProgress = BuildProgressPage();

            contentHost.Controls.Add(pageProgress);
            contentHost.Controls.Add(pageCredentials);
            contentHost.Controls.Add(pageSelect);
        }

        private readonly ToolTip headerToolTip = new ToolTip();

        private void BuildHeader()
        {
            header = new Panel { Dock = DockStyle.Top, Height = 84, BackColor = Brand };
            Controls.Add(header);

            Icon appIcon = TryLoadIcon();
            PictureBox logo = new PictureBox
            {
                Size = new Size(40, 40),
                Location = new Point(28, 22),
                SizeMode = PictureBoxSizeMode.Zoom,
                BackColor = Brand
            };
#if NET6_0_OR_GREATER
            if (UiScale.Factor != 1f)
            {
                // High-DPI: pick the sharpest frame of the icon for the larger logo.
                try { using (Icon sized = new Icon(appIcon, UiScale.S(new Size(40, 40)))) logo.Image = sized.ToBitmap(); }
                catch { try { logo.Image = appIcon.ToBitmap(); } catch { } }
            }
            else
#endif
            try { logo.Image = appIcon.ToBitmap(); } catch { }
            header.Controls.Add(logo);

            Label brand = new Label
            {
                AutoSize = true,
                Text = "NUTRICULA",
                Font = UiHelpers.UiFont(15f, FontStyle.Bold),
                ForeColor = Color.White,
                Location = new Point(80, 18)
            };
            header.Controls.Add(brand);

            // Subtitle is the product line plus the version as ONE plain
            // label ("Expert Advisor 3.1"), same font/size/style throughout,
            // centered under the (larger) brand title above it.
            Label title = new Label
            {
                AutoSize = true,
                Text = "Expert Advisor " + AppConfig.Version,
                Font = UiHelpers.UiFont(9.5f),
                ForeColor = Color.FromArgb(206, 211, 228),
                Location = new Point(81, 46)
            };
            header.Controls.Add(title);
            // (Measured label widths are real pixels; the geometry here is in design pixels.)
            title.Location = new Point(brand.Left + (UiScale.L(brand.Width) - UiScale.L(title.Width)) / 2, 46);

            // Right side of the header: a small credit line plus quick links to the
            // website and Telegram support, so that space isn't left empty.
            Label byLabel = new Label
            {
                AutoSize = true,
                Text = "by Highflyers co.",
                Font = new Font("Segoe UI", 8f, FontStyle.Italic),
                ForeColor = Color.FromArgb(206, 211, 228),
                BackColor = Color.Transparent
            };
            header.Controls.Add(byLabel);
            byLabel.Location = new Point(UiScale.L(ClientSize.Width) - 20 - UiScale.L(byLabel.Width), 16);

            HeaderIconButton webButton;
            HeaderIconButton chatButton;
            {
                // Center the two buttons as a group directly under the label above them,
                // with equal spacing before, between, and after (space-evenly), rather
                // than right-aligning them against the header edge.
                const int buttonSize = 34;
                float gap = (UiScale.L(byLabel.Width) - buttonSize * 2) / 3f;
                if (gap < 4f) gap = 4f;

                int rowLeft = byLabel.Left;
                int chatLeft = rowLeft + (int)Math.Round(gap);
                int webLeft = chatLeft + buttonSize + (int)Math.Round(gap);

                chatButton = new HeaderIconButton(UiHelpers.GlyphSendFill) { Location = new Point(chatLeft, 40), CustomIconDrawer = UiHelpers.DrawChatGlyph };
                webButton = new HeaderIconButton(UiHelpers.GlyphGlobe) { Location = new Point(webLeft, 40), CustomIconDrawer = UiHelpers.DrawGlobeGlyph };
            }

            chatButton.Click += delegate { OpenUrl(AppConfig.SupportUrl); };
            header.Controls.Add(chatButton);
            headerToolTip.SetToolTip(chatButton, "Chat with support on Telegram");

            webButton.Click += delegate { OpenUrl(AppConfig.WebsiteUrl); };
            header.Controls.Add(webButton);
            headerToolTip.SetToolTip(webButton, "Visit our website");
        }

        private void BuildFooter()
        {
            footer = new Panel { Dock = DockStyle.Bottom, Height = 68, BackColor = UiHelpers.Surface };
            Controls.Add(footer);
            footer.BringToFront();

            Panel divider = new Panel { Dock = DockStyle.Top, Height = 1, BackColor = UiHelpers.Border };
            footer.Controls.Add(divider);

            guideButton = new MaterialButton("Installation Guide", UiHelpers.GlyphPlay, ButtonKind.Text)
            {
                Location = new Point(28, 14),
                Size = new Size(190, 40),
                UseCircularIcon = true,
                CustomIconDrawer = UiHelpers.DrawPlayGlyph
            };
            guideButton.Click += delegate { OpenUrl(AppConfig.InstallationGuideUrl); };
            footer.Controls.Add(guideButton);

            buyButton = new MaterialButton("Buy Premium License", UiHelpers.GlyphShoppingCart, ButtonKind.Text)
            {
                Location = new Point(226, 14),
                Size = new Size(215, 40),
                UseCircularIcon = true,
                TextColor = UiHelpers.BrandColor,
                CustomIconDrawer = UiHelpers.DrawShoppingBagGlyph
            };
            buyButton.Click += delegate { OpenUrl(AppConfig.PremiumPurchaseUrl); };
            footer.Controls.Add(buyButton);

            // Bottom-right of the same row, opposite the guide/buy buttons.
            // Hidden until RefreshUninstallButtonVisibilityAsync's scan (run
            // from the constructor, right after BuildUi) finds any trace of
            // Nutricula already on this computer.
            const int uninstallButtonWidth = 180;
            uninstallButton = new MaterialButton("Uninstall Nutricula", UiHelpers.GlyphCancel, ButtonKind.Text)
            {
                Location = new Point(UiScale.L(ClientSize.Width) - 28 - uninstallButtonWidth, 14),
                Size = new Size(uninstallButtonWidth, 40),
                UseCircularIcon = false,
                TextColor = UiHelpers.TextMuted,
                Visible = false,
                CustomIconDrawer = (g, box, color) => UiHelpers.DrawNudgedUp(UiHelpers.DrawCancelGlyph, g, box, color)
            };
            uninstallButton.Click += delegate { OnUninstallTapped(); };
            footer.Controls.Add(uninstallButton);
        }

        private Panel BuildSelectPage()
        {
            // Fixed design size (not Dock = Fill) so the page keeps its full designed
            // height even when contentHost itself has been clamped shorter than that on
            // a low-resolution screen - see InitializeForm's own comment. contentHost's
            // AutoScroll then supplies a scrollbar for the difference instead of any
            // control silently being pushed off-screen and unreachable.
            Panel page = new Panel
            {
                Location = new Point(contentHost.Padding.Left, contentHost.Padding.Top),
                Size = new Size(PageWidth, PageContentHeight),
                BackColor = UiHelpers.Background
            };

            Label sectionTitle = new Label
            {
                AutoSize = true,
                Text = "Choose an installation option:",
                Font = new Font("Segoe UI Semibold", 13f),
                ForeColor = UiHelpers.TextDark,
                Location = new Point(0, 0)
            };
            page.Controls.Add(sectionTitle);

            Label sectionSubtitle = new Label
            {
                AutoSize = false,
                Size = new Size(PageWidth, 30),
                Text = "Nutricula will be automatically installed on every MetaTrader 4 and 5 version found on this computer.",
                Font = new Font("Segoe UI", 9f),
                ForeColor = UiHelpers.TextMuted,
                Location = new Point(0, 27)
            };
            page.Controls.Add(sectionSubtitle);

            freeTile = new OptionTile(InstallMode.Free, "FREE", "Install Free Version", "Install the free Nutricula files without license activation.")
            { Location = new Point(0, 62), Width = PageWidth };
            premiumTile = new OptionTile(InstallMode.Premium, "PRO", "Install Premium Version", "Install Nutricula and activate a purchase license on this computer.")
            { Location = new Point(0, 160), Width = PageWidth };
            transferTile = new OptionTile(InstallMode.Transfer, "SWITCH", "Transfer License to This Computer", "Install Nutricula and move the existing license to this computer.")
            { Location = new Point(0, 258), Width = PageWidth };

            freeTile.Click += delegate { OnOptionTapped(InstallMode.Free); };
            premiumTile.Click += delegate { OnOptionTapped(InstallMode.Premium); };
            transferTile.Click += delegate { OnOptionTapped(InstallMode.Transfer); };

            page.Controls.Add(freeTile);
            page.Controls.Add(premiumTile);
            page.Controls.Add(transferTile);

            page.Controls.Add(UiHelpers.CreatePromoImageBox(new Point(0, PromoImageY), new Size(PageWidth, PromoImageHeight)));

            return page;
        }

        private Panel BuildCredentialsPage()
        {
            // Fixed design size (not Dock = Fill) so the page keeps its full designed
            // height even when contentHost itself has been clamped shorter than that on
            // a low-resolution screen - see InitializeForm's own comment. contentHost's
            // AutoScroll then supplies a scrollbar for the difference instead of any
            // control silently being pushed off-screen and unreachable.
            Panel page = new Panel
            {
                Location = new Point(contentHost.Padding.Left, contentHost.Padding.Top),
                Size = new Size(PageWidth, PageContentHeight),
                BackColor = UiHelpers.Background
            };

            credTitleLabel = new Label
            {
                AutoSize = true,
                Font = new Font("Segoe UI Semibold", 13f),
                ForeColor = UiHelpers.TextDark,
                Location = new Point(0, 0)
            };
            page.Controls.Add(credTitleLabel);

            credSubtitleLabel = new Label
            {
                AutoSize = false,
                Size = new Size(PageWidth, 34),
                Font = new Font("Segoe UI", 9f),
                ForeColor = UiHelpers.TextMuted,
                Location = new Point(0, 27)
            };
            page.Controls.Add(credSubtitleLabel);

            credentialsCard = new Panel { Location = new Point(0, 78), Size = new Size(PageWidth, CredentialsCardHeightBase), BackColor = UiHelpers.Background };
            credentialsCard.Paint += delegate (object sender, PaintEventArgs e)
            {
                e.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
                Size logical = UiScale.BeginPaint(e.Graphics, credentialsCard); // design pixels (== real size on Windows)
                // Paint the page background first so the corners outside the rounded
                // shape blend with the page instead of showing a square white patch.
                using (Brush pageBrush = new SolidBrush(UiHelpers.Background))
                    e.Graphics.FillRectangle(pageBrush, new Rectangle(0, 0, logical.Width, logical.Height));
                UiHelpers.DrawRounded(e.Graphics, new Rectangle(0, 0, logical.Width - 1, logical.Height - 1), 14, UiHelpers.Surface, UiHelpers.Border);
            };
            page.Controls.Add(credentialsCard);

            Label emailCaption = new Label { AutoSize = true, Text = "Email:", Font = UiHelpers.UiFont(9.5f, FontStyle.Bold), ForeColor = UiHelpers.TextDark, Location = new Point(18, 16), BackColor = Color.Transparent };
            credentialsCard.Controls.Add(emailCaption);
            Panel emailWrap = BuildFieldWrap(UiHelpers.DrawMailGlyph, new Point(18, 36), credentialsCard.Width - 36, out emailBox);
            credentialsCard.Controls.Add(emailWrap);

            // 2026 wording change (project owner's request): shown to the
            // user as "License Key" everywhere in this UI - purely a
            // label change, not a functional one. The field itself, the
            // variable (purchaseKeyBox), and everything sent to the
            // server (purchase_key) are still "purchase key" internally
            // and are deliberately left alone.
            Label purchaseCaption = new Label { AutoSize = true, Text = "License Key:", Font = UiHelpers.UiFont(9.5f, FontStyle.Bold), ForeColor = UiHelpers.TextDark, Location = new Point(18, 96), BackColor = Color.Transparent };
            credentialsCard.Controls.Add(purchaseCaption);
            Panel purchaseWrap = BuildFieldWrap(UiHelpers.DrawKeyGlyph, new Point(18, 116), credentialsCard.Width - 36, out purchaseKeyBox);
            credentialsCard.Controls.Add(purchaseWrap);

            // Transfer Key: only relevant (visible + required) in Transfer mode. Hidden by
            // default; LayoutCredentialsFields() toggles it and repositions everything
            // below it when the mode changes.
            transferCaption = new Label { AutoSize = true, Text = "Transfer Key:", Font = UiHelpers.UiFont(9.5f, FontStyle.Bold), ForeColor = UiHelpers.TextDark, Location = new Point(18, 176), BackColor = Color.Transparent, Visible = false };
            credentialsCard.Controls.Add(transferCaption);
            transferFieldWrap = BuildFieldWrap(UiHelpers.DrawKeyGlyph, new Point(18, 196), credentialsCard.Width - 36, out transferKeyBox);
            transferFieldWrap.Visible = false;
            credentialsCard.Controls.Add(transferFieldWrap);

            helperLabel = new Label
            {
                AutoSize = false,
                Size = new Size(credentialsCard.Width - 36, 30),
                Text = "Required for Premium installation.",
                Font = UiHelpers.UiFont(9f),
                ForeColor = UiHelpers.TextMuted,
                Location = new Point(18, 172),
                BackColor = Color.Transparent
            };
            credentialsCard.Controls.Add(helperLabel);

            backButton = new MaterialButton("Back", UiHelpers.GlyphBack, ButtonKind.Outline) { Location = new Point(0, 308), Size = new Size(140, 46), CustomIconDrawer = (g, box, color) => UiHelpers.DrawNudgedUp(UiHelpers.DrawBackArrowGlyph, g, box, color) };
            backButton.Click += delegate { ShowPage(pageSelect); };
            page.Controls.Add(backButton);

            installButton = new MaterialButton("Install", UiHelpers.GlyphDownload, ButtonKind.Filled)
            {
                Location = new Point(PageWidth - 170, 308),
                Size = new Size(170, 46),
                FillColor = UiHelpers.Success,
                CustomIconDrawer = (g, box, color) => UiHelpers.DrawNudgedUp(UiHelpers.DrawDownloadGlyph, g, box, color)
            };
            installButton.Click += async delegate { await OnInstallTappedAsync(); };
            page.Controls.Add(installButton);

            // Promo image: same fixed spot as the select/progress pages, but only relevant
            // in Premium mode - Transfer mode uses this space for the extra field instead.
            credentialsPromoImage = UiHelpers.CreatePromoImageBox(new Point(0, PromoImageY), new Size(PageWidth, PromoImageHeight));
            credentialsPromoImage.Visible = false;
            page.Controls.Add(credentialsPromoImage);

            return page;
        }

        /// <summary>
        /// Shows/hides and repositions the Transfer Key field and everything below it
        /// depending on mode. Premium mode is untouched (same card height, same button
        /// position as before); Transfer mode grows the card to fit the extra field and
        /// pushes the helper text and buttons down to match.
        /// </summary>
        private void LayoutCredentialsFields(InstallMode mode)
        {
            bool showTransfer = mode == InstallMode.Transfer;
            transferCaption.Visible = showTransfer;
            transferFieldWrap.Visible = showTransfer;
            credentialsPromoImage.Visible = !showTransfer;

            int cardHeight = showTransfer ? CredentialsCardHeightTransfer : CredentialsCardHeightBase;
            // Runtime layout: UiScale.S converts design pixels to real pixels (identity on Windows).
            credentialsCard.Size = UiScale.S(new Size(PageWidth, cardHeight));
            credentialsCard.Invalidate();

            helperLabel.Location = new Point(UiScale.S(18), UiScale.S(showTransfer ? 252 : 172));

            int buttonsY = credentialsCard.Top + UiScale.S(cardHeight + 20);
            backButton.Location = new Point(0, buttonsY);
            installButton.Location = new Point(UiScale.S(PageWidth - 170), buttonsY);
        }

        private Panel BuildFieldWrap(Action<Graphics, RectangleF, Color> iconDrawer, Point location, int width, out TextBox textBox)
        {
            Panel wrap = new Panel { Location = location, Size = new Size(width, 46), BackColor = UiHelpers.Surface };
            wrap.Paint += delegate (object sender, PaintEventArgs e)
            {
                e.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
                Size logical = UiScale.BeginPaint(e.Graphics, wrap);
                UiHelpers.DrawRounded(e.Graphics, new Rectangle(0, 0, logical.Width - 1, logical.Height - 1), 10, UiHelpers.Surface, UiHelpers.Border);
            };

            // Drawn as a plain vector icon (not the "Segoe MDL2 Assets" icon font, which
            // only ships starting with Windows 10 - see UiHelpers.DrawBackArrowGlyph's own
            // comment) so this field icon renders correctly on every Windows version.
            Panel icon = new Panel
            {
                Size = new Size(28, 46),
                Location = new Point(10, 0),
                BackColor = Color.Transparent
            };
            icon.Paint += delegate (object sender, PaintEventArgs e)
            {
                e.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
                Size logical = UiScale.BeginPaint(e.Graphics, icon);
                if (iconDrawer != null)
                    iconDrawer(e.Graphics, new RectangleF(0, 0, logical.Width, logical.Height), UiHelpers.TextMuted);
            };
            wrap.Controls.Add(icon);

            TextBox box = new TextBox
            {
                BorderStyle = BorderStyle.None,
                Font = UiHelpers.UiFont(10f),
                Location = new Point(44, 14),
                Width = width - 58,
                BackColor = UiHelpers.Surface
            };
            wrap.Controls.Add(box);
            textBox = box;
            return wrap;
        }

        private Panel BuildProgressPage()
        {
            // Fixed design size (not Dock = Fill) so the page keeps its full designed
            // height even when contentHost itself has been clamped shorter than that on
            // a low-resolution screen - see InitializeForm's own comment. contentHost's
            // AutoScroll then supplies a scrollbar for the difference instead of any
            // control silently being pushed off-screen and unreachable.
            Panel page = new Panel
            {
                Location = new Point(contentHost.Padding.Left, contentHost.Padding.Top),
                Size = new Size(PageWidth, PageContentHeight),
                BackColor = UiHelpers.Background
            };

            runningPanel = new Panel { Location = new Point(0, 110), Size = new Size(PageWidth, 120), BackColor = UiHelpers.Background };
            page.Controls.Add(runningPanel);

            progressStatusLabel = new Label
            {
                AutoSize = false,
                Size = new Size(PageWidth, 26),
                Text = "Installing Nutricula...",
                Font = new Font("Segoe UI Semibold", 11.5f),
                ForeColor = UiHelpers.TextDark,
                TextAlign = ContentAlignment.MiddleCenter,
                Location = new Point(0, 0)
            };
            runningPanel.Controls.Add(progressStatusLabel);

            progressBar = new IndeterminateBar { Location = new Point(0, 50), Size = new Size(PageWidth, 8) };
            runningPanel.Controls.Add(progressBar);

            subStatusLabel = new Label
            {
                AutoSize = false,
                Size = new Size(PageWidth, 40),
                Font = new Font("Segoe UI", 8.7f),
                ForeColor = UiHelpers.TextMuted,
                TextAlign = ContentAlignment.MiddleCenter,
                Location = new Point(0, 62)
            };
            runningPanel.Controls.Add(subStatusLabel);

            resultPanel = new Panel
            {
                Location = new Point(0, 90),
                Size = new Size(PageWidth, 360),
                BackColor = UiHelpers.Background,
                Visible = false
            };
            page.Controls.Add(resultPanel);
            // Fixed-size children (badge, buttons) can't self-center via Anchor, so redo
            // their centering whenever this panel's width changes (including on window resize).
            resultPanel.Resize += delegate
            {
#if NET6_0_OR_GREATER
                // UiScale.ScaleTree resizes this panel once at startup; the buttons are
                // scaled by that same pass, so don't re-lay them out (and double-scale) now.
                if (scalingLayout) return;
#endif
                LayoutResultButtons(lastResultSuccess);
            };

            resultBadge = new ResultBadge { Location = new Point((PageWidth - 84) / 2, 0) };
            resultPanel.Controls.Add(resultBadge);

            resultMessageLabel = new NonIBeamRichTextBox
            {
                DetectUrls = false,
                ReadOnly = true,
                BorderStyle = BorderStyle.None,
                BackColor = UiHelpers.Background,
                ForeColor = UiHelpers.TextDark,
                ScrollBars = RichTextBoxScrollBars.None,
                WordWrap = true,
                TabStop = false,
                Size = new Size(PageWidth, 56),
                Font = UiHelpers.UiFont(11f, FontStyle.Bold),
                Location = new Point(0, 100)
            };
            resultPanel.Controls.Add(resultMessageLabel);

            finishButton = new MaterialButton("Finish", UiHelpers.GlyphCheck, ButtonKind.Filled)
            {
                Location = new Point((PageWidth - 180) / 2, 164),
                Size = new Size(180, 46),
                CustomIconDrawer = (g, box, color) => UiHelpers.DrawNudgedUp(UiHelpers.DrawCheckGlyph, g, box, color)
            };
            finishButton.Click += delegate { Close(); };
            resultPanel.Controls.Add(finishButton);

            tryAgainButton = new MaterialButton("Try Again", UiHelpers.GlyphSync, ButtonKind.Outline)
            {
                Size = new Size(170, 46),
                Visible = false,
                CustomIconDrawer = (g, box, color) => UiHelpers.DrawNudgedUp(UiHelpers.DrawSyncGlyph, g, box, color)
            };
            tryAgainButton.Click += delegate { OnTryAgainTapped(); };
            resultPanel.Controls.Add(tryAgainButton);

            // Small install summary, pinned to the very bottom of the window (a few px
            // of breathing room above the edge) rather than crowding the result card.
            resultSummaryLabel = new Label
            {
                Dock = DockStyle.Bottom,
                Height = 20,
                Font = new Font("Segoe UI", 7.2f),
                ForeColor = Color.Black,
                TextAlign = ContentAlignment.MiddleCenter,
                Visible = false
            };
            page.Controls.Add(resultSummaryLabel);

            return page;
        }

        private sealed class NonIBeamRichTextBox : RichTextBox
        {
            protected override void WndProc(ref Message m)
            {
                const int WM_SETCURSOR = 0x0020;
                const int WM_LBUTTONDOWN = 0x0201;
                const int WM_MOUSEMOVE = 0x0200;
                const int WM_LBUTTONUP = 0x0202;
        
                if (m.Msg == WM_SETCURSOR)
                {
                    Cursor.Current = Cursors.Default;
                    return;
                }
        
                if (m.Msg == WM_LBUTTONDOWN ||
                    m.Msg == WM_MOUSEMOVE ||
                    m.Msg == WM_LBUTTONUP)
                {
                    SelectionLength = 0;
                    SelectionStart = 0;
                    return;
                }
        
                base.WndProc(ref m);
            }
        
            protected override bool IsInputKey(Keys keyData)
            {
                if (keyData == Keys.Control ||
                    keyData == Keys.A ||
                    keyData == Keys.C)
                {
                    return false;
                }
        
                return base.IsInputKey(keyData);
            }
        }
        // =====================================================================
        // Navigation / flow
        // =====================================================================
        private void ShowPage(Panel page)
        {
            if (page == null) return;
            pageSelect.Visible = page == pageSelect;
            pageCredentials.Visible = page == pageCredentials;
            pageProgress.Visible = page == pageProgress;
            page.BringToFront();
            footer.Visible = page != pageProgress;
        }

        private void OnOptionTapped(InstallMode mode)
        {
            if (running) return;
            selectedMode = mode;

            // No Administrator / elevation check any more: the whole product
            // is a per-user, non-elevated install (the Coordinator runs as
            // the user-session Broker, installed under %LocalAppData% with a
            // per-user HKCU uninstall entry - see
            // InstallerService.GetCoordinatorInstallDir / RegisterUninstaller),
            // so no install mode needs admin at all. The app.manifest now
            // requests asInvoker, so there is never a UAC prompt to gate on.

            if (mode == InstallMode.Free)
            {
                StartInstall();
                return;
            }

            credTitleLabel.Text = mode == InstallMode.Premium ? "Activate Premium License" : "Transfer License to This Computer";
            credSubtitleLabel.Text = mode == InstallMode.Premium
                ? "Enter your Email and License Key to activate a license on this computer."
                : "Enter your Email, License Key, and Transfer Key to move your existing license to this computer.";
            helperLabel.ForeColor = UiHelpers.TextMuted;
            helperLabel.Text = mode == InstallMode.Premium
                ? "Required for Premium installation."
                : "Required for license transfer.";
            LayoutCredentialsFields(mode);
            ShowPage(pageCredentials);
        }

        private async Task OnInstallTappedAsync()
        {
            if (running) return;

            string email = emailBox.Text.Trim();
            string key = purchaseKeyBox.Text;
            string transferKey = transferKeyBox != null ? transferKeyBox.Text : string.Empty;
            bool requireTransferKey = selectedMode == InstallMode.Transfer;

            string validationError;
            if (!ValidateCredentials(email, key, transferKey, requireTransferKey, out validationError))
            {
                helperLabel.ForeColor = UiHelpers.Error;
                helperLabel.Text = validationError;
                return;
            }

            StartInstall();
            await Task.CompletedTask;
        }

        private void StartInstall()
        {
            isUninstallRun = false;
            ShowPage(pageProgress);
            runningPanel.Visible = true;
            resultPanel.Visible = false;
            progressStatusLabel.Text = "Installing Nutricula...";
            // No status/log line is shown while installing - just the fixed title and the
            // indeterminate progress bar below it.
            subStatusLabel.Text = string.Empty;
            subStatusLabel.Visible = false;
            progressBar.StartAnimating();
            _ = RunInstallAsync();
        }

        private async Task RunInstallAsync()
        {
            running = true;

            try
            {
                // Run terminal discovery on a background thread so the window
                // never freezes while the disk/registry are being scanned. No status
                // text is surfaced from this - the caller only needs the final result.
                var progress = new Progress<ProgressUpdate>(delegate { });

                InstallResult result = await installer.RunAsync(
                    selectedMode,
                    emailBox != null ? emailBox.Text.Trim() : string.Empty,
                    purchaseKeyBox != null ? purchaseKeyBox.Text : string.Empty,
                    transferKeyBox != null ? transferKeyBox.Text : string.Empty,
                    cts.Token,
                    progress,
                    AppendLog,
                    ShowConfirmationDialogAsync);

                ShowResult(result.OverallSuccess, result.FinalMessage, result.Mt4Count, result.Mt5Count);
            }
            catch (OperationCanceledException)
            {
                ShowResult(false, "The installation was cancelled.", 0, 0);
            }
            catch (Exception ex)
            {
                ShowResult(false, "The installation could not be completed: " + ex.Message, 0, 0);
            }
            finally
            {
                running = false;
            }
        }

        /// <summary>
        /// Shows a modal confirmation dialog with custom button text and
        /// returns the user's choice - the delegate InstallerService.RunAsync
        /// calls for the 2026 identity-warning flow (see its own comments
        /// for exactly when this fires). A plain MessageBox cannot supply
        /// custom button text, so this builds a minimal custom Form instead.
        /// </summary>
        private Task<bool> ShowConfirmationDialogAsync(string message, string yesButtonText, string noButtonText)
        {
            var tcs = new TaskCompletionSource<bool>();

            using (var dialog = new Form())
            {
                dialog.Text = "Nutricula";
                dialog.FormBorderStyle = FormBorderStyle.FixedDialog;
                dialog.StartPosition = FormStartPosition.CenterParent;
                dialog.MinimizeBox = false;
                dialog.MaximizeBox = false;
                dialog.ClientSize = UiScale.S(new Size(460, 220));

                var label = new Label
                {
                    Text = message,
                    AutoSize = false,
                    Location = new Point(UiScale.S(20), UiScale.S(20)),
                    Size = UiScale.S(new Size(420, 120)),
                    TextAlign = ContentAlignment.TopLeft
                };
                dialog.Controls.Add(label);

                var yesButton = new Button
                {
                    Text = yesButtonText,
                    Size = UiScale.S(new Size(420, 32)),
                    Location = new Point(UiScale.S(20), UiScale.S(150)),
                    DialogResult = DialogResult.Yes
                };
                dialog.Controls.Add(yesButton);

                var noButton = new Button
                {
                    Text = noButtonText,
                    Size = UiScale.S(new Size(420, 32)),
                    Location = new Point(UiScale.S(20), UiScale.S(186)),
                    DialogResult = DialogResult.No
                };
                dialog.Controls.Add(noButton);

                dialog.AcceptButton = null; // no default - the user must deliberately click one
                DialogResult chosen = dialog.ShowDialog(this);
                tcs.SetResult(chosen == DialogResult.Yes);
            }

            return tcs.Task;
        }

        private void ShowResult(bool success, string message, int mt4Count, int mt5Count)
        {
            progressBar.StopAnimating();
            runningPanel.Visible = false;
            resultBadge.SetSuccess(success);
            SetResultMessage(success, message);

            if (success && !isUninstallRun)
            {
                resultSummaryLabel.Text = "MT4: " + mt4Count + "  |  MT5: " + mt5Count + "  case(s) found.";
            }

            lastResultSuccess = success;
            LayoutResultButtons(success);
            resultPanel.Visible = true;
        }

        private void SetResultMessage(bool success, string message)
        {
            resultMessageLabel.Clear();

            string text = message ?? string.Empty;
            resultMessageLabel.AppendText(text);

            resultMessageLabel.Select(0, resultMessageLabel.TextLength);
            resultMessageLabel.SelectionAlignment = HorizontalAlignment.Center;
            resultMessageLabel.SelectionFont = UiHelpers.UiFont(11f, FontStyle.Bold);
            resultMessageLabel.SelectionColor = success ? UiHelpers.Success : UiHelpers.Error;

            if (success)
            {
                string marker = "\n\nDon't forget that in MetaTrader";
                int reminderStart = text.IndexOf(marker, StringComparison.Ordinal);

                if (reminderStart >= 0)
                {
                    int reminderLength = text.Length - reminderStart;

                    resultMessageLabel.Select(reminderStart, reminderLength);
                    resultMessageLabel.SelectionFont = UiHelpers.UiFont(10f, FontStyle.Regular);
                    resultMessageLabel.SelectionColor = Color.FromArgb(110, 110, 110);
                    
                }
            }

            resultMessageLabel.Select(0, 0);
        }

        private void LayoutResultButtons(bool success)
        {
            if (resultPanel == null || finishButton == null || tryAgainButton == null) return;

            int w = resultPanel.Width;

            if (resultBadge != null)
                resultBadge.Left = (w - resultBadge.Width) / 2;

            int messageHeight = 0;
            
            if (resultMessageLabel != null)
            {
                string text = resultMessageLabel.Text ?? string.Empty;
            
                Size measured = TextRenderer.MeasureText(
                    text,
                    resultMessageLabel.Font,
                    new Size(w - UiScale.S(24), int.MaxValue),
                    TextFormatFlags.WordBreak |
                    TextFormatFlags.HorizontalCenter |
                    TextFormatFlags.NoPadding);
            
                messageHeight = measured.Height + UiScale.S(2);
            
                int maxMessageHeight = UiScale.S(170);
                if (messageHeight > maxMessageHeight)
                    messageHeight = maxMessageHeight;
            
                resultMessageLabel.Size = new Size(w, messageHeight);
            }
            
            int buttonY = resultMessageLabel.Top + messageHeight + UiScale.S(success ? 12 : 23);

            if (success)
            {
                tryAgainButton.Visible = false;
                if (resultSummaryLabel != null) resultSummaryLabel.Visible = !isUninstallRun;

                finishButton.Text2 = "Finish";
                finishButton.Size = UiScale.S(new Size(180, 46));
                finishButton.Location = new Point((w - finishButton.Width) / 2, buttonY);
            }
            else
            {
                if (resultSummaryLabel != null) resultSummaryLabel.Visible = false;

                finishButton.Text2 = "Close";
                finishButton.Size = UiScale.S(new Size(170, 46));
                tryAgainButton.Size = UiScale.S(new Size(170, 46));

                int gap = UiScale.S(14);
                int totalWidth = tryAgainButton.Width + gap + finishButton.Width;
                int startX = (w - totalWidth) / 2;

                tryAgainButton.Location = new Point(startX, buttonY);
                finishButton.Location = new Point(startX + tryAgainButton.Width + gap, buttonY);
                tryAgainButton.Visible = true;
            }
        }

        private void OnTryAgainTapped()
        {
            if (running) return;

            if (isUninstallRun)
            {
                // Re-check MetaTrader too - the most likely reason an
                // uninstall attempt failed is a locked file, and the person
                // may have just closed MetaTrader in response to the
                // original gate's message.
                if (!Program.EnsureMetaTraderClosed("be removed")) return;
                StartUninstall();
                return;
            }

            if (selectedMode == InstallMode.Free)
            {
                // Same window, same flow: the progress indicator starts moving again
                // and the install is simply re-attempted from scratch.
                StartInstall();
            }
            else
            {
                // Go back to the credentials page without clearing anything the user
                // already typed, so they can retry as-is or fix a mistake first.
                ShowPage(pageCredentials);
            }
        }

        private bool ValidateCredentials(string email, string key, string transferKey, bool requireTransferKey, out string error)
        {
            bool emailMissing = string.IsNullOrWhiteSpace(email);
            bool keyMissing = string.IsNullOrWhiteSpace(key);
            bool transferMissing = requireTransferKey && string.IsNullOrWhiteSpace(transferKey);

            if (emailMissing || keyMissing || transferMissing)
            {
                error = requireTransferKey
                    ? "Email, License Key, and Transfer Key are all required."
                    : "Email and License Key are both required.";
                return false;
            }

            try
            {
                var address = new System.Net.Mail.MailAddress(email);
                if (!string.Equals(address.Address, email, StringComparison.OrdinalIgnoreCase))
                {
                    error = "Please enter a valid email address.";
                    return false;
                }
            }
            catch
            {
                error = "Please enter a valid email address.";
                return false;
            }

            error = null;
            return true;
        }

        private void AppendLog(string message)
        {
            // Intentionally a no-op: no log or status text is shown during installation.
            // The installer/discovery services still call this delegate internally, so
            // it is kept as a harmless sink rather than removing the parameter everywhere.
        }

        private void OpenUrl(string url)
        {
            try
            {
                System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo
                {
                    FileName = url,
                    UseShellExecute = true
                });
            }
            catch
            {
                // Silently ignore - opening the browser is a convenience action only.
            }
        }
    }
}
