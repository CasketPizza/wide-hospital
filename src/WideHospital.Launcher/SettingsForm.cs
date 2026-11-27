namespace WideHospital;

internal sealed class SettingsForm : Form
{
    private readonly ComboBox aspect = new() { DropDownStyle = ComboBoxStyle.DropDownList };
    private readonly ComboBox display = new() { DropDownStyle = ComboBoxStyle.DropDownList };
    private readonly ComboBox scaling = new() { DropDownStyle = ComboBoxStyle.DropDownList };
    internal DisplaySettings Settings { get; private set; }

    internal SettingsForm(DisplaySettings settings)
    {
        Settings = settings;
        Text = "Wide Hospital Display Settings";
        ClientSize = new Size(360, 205);
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = false; MinimizeBox = false; StartPosition = FormStartPosition.CenterScreen;
        Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath);

        aspect.Items.AddRange(Program.Aspects); display.Items.AddRange(Program.Displays); scaling.Items.AddRange(Program.Scalings);
        aspect.SelectedItem = settings.Aspect; display.SelectedItem = settings.Display; scaling.SelectedItem = settings.Scaling;
        aspect.Width = display.Width = scaling.Width = 175;

        var table = new TableLayoutPanel { Dock = DockStyle.Fill, Padding = new Padding(14), ColumnCount = 2, RowCount = 4 };
        table.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 42)); table.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 58));
        AddRow(table, 0, "Aspect ratio:", aspect); AddRow(table, 1, "Display mode:", display); AddRow(table, 2, "Window scaling:", scaling);
        var launch = new Button { Text = "Launch", DialogResult = DialogResult.OK, Width = 110, Height = 30, Anchor = AnchorStyles.None };
        launch.Click += (_, _) => Settings = new DisplaySettings
        {
            Aspect = (string)aspect.SelectedItem!, Display = (string)display.SelectedItem!, Scaling = (string)scaling.SelectedItem!
        };
        table.Controls.Add(launch, 0, 3); table.SetColumnSpan(launch, 2);
        Controls.Add(table); AcceptButton = launch;
    }

    private static void AddRow(TableLayoutPanel table, int row, string label, Control control)
    {
        table.RowStyles.Add(new RowStyle(SizeType.Absolute, 40));
        table.Controls.Add(new Label { Text = label, AutoSize = true, Anchor = AnchorStyles.Left }, 0, row);
        control.Anchor = AnchorStyles.Left; table.Controls.Add(control, 1, row);
    }
}
