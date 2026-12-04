package com.securefile.ui;

import com.securefile.db.DatabaseManager;
import com.securefile.db.DbConfig;

import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JDialog;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JPasswordField;
import javax.swing.JTextField;
import javax.swing.border.EmptyBorder;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Cursor;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.Frame;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.util.Arrays;

/**
 * Modal dialog allowing the user to configure local MySQL credentials on any laptop
 * and test/initialize the {@code securefile} database schema in one click.
 */
public final class DbSettingsDialog extends JDialog {

    private static final Color BG_DARK = new Color(15, 23, 42);
    private static final Color BG_INPUT = new Color(30, 41, 59);
    private static final Color BORDER_SUBTLE = new Color(51, 65, 85);
    private static final Color TEXT_LIGHT = new Color(248, 250, 252);
    private static final Color TEXT_MUTED = new Color(148, 163, 184);

    private final JCheckBox enabledCheck = new JCheckBox("Enable MySQL Audit & Key Registry");
    private final JTextField hostField = styledField();
    private final JTextField portField = styledField();
    private final JTextField dbField = styledField();
    private final JTextField userField = styledField();
    private final JPasswordField passField = new JPasswordField();

    public DbSettingsDialog(Frame owner, DatabaseManager dbManager) {
        super(owner, "SecureFile — Local MySQL Settings", true);
        setDefaultCloseOperation(DISPOSE_ON_CLOSE);
        setMinimumSize(new Dimension(480, 380));
        setSize(500, 390);
        setLocationRelativeTo(owner);
        setResizable(true);

        DbConfig current = dbManager.getConfig();
        enabledCheck.setSelected(current.isEnabled());
        hostField.setText(current.getHost());
        portField.setText(Integer.toString(current.getPort()));
        dbField.setText(current.getDatabase());
        userField.setText(current.getUsername());
        char[] pw = current.getPassword();
        passField.setText(new String(pw));
        Arrays.fill(pw, '\0');

        JPanel root = new JPanel(new BorderLayout(10, 12));
        root.setBackground(BG_DARK);
        root.setBorder(new EmptyBorder(16, 18, 16, 18));

        JLabel info = new JLabel("<html>Configure the local MySQL instance for this laptop.<br>"
                + "Database &amp; tables are created automatically on connect.</html>");
        info.setFont(new Font("Segoe UI", Font.PLAIN, 12));
        info.setForeground(TEXT_MUTED);
        root.add(info, BorderLayout.NORTH);

        JPanel form = new JPanel(new GridBagLayout());
        form.setOpaque(false);
        GridBagConstraints gbc = new GridBagConstraints();
        gbc.insets = new Insets(4, 4, 4, 4);
        gbc.fill = GridBagConstraints.HORIZONTAL;

        enabledCheck.setOpaque(false);
        enabledCheck.setForeground(TEXT_LIGHT);
        enabledCheck.setFont(new Font("Segoe UI", Font.BOLD, 12));
        gbc.gridx = 0;
        gbc.gridy = 0;
        gbc.gridwidth = 2;
        form.add(enabledCheck, gbc);
        gbc.gridwidth = 1;

        addRow(form, gbc, 1, "Host:", hostField);
        addRow(form, gbc, 2, "Port:", portField);
        addRow(form, gbc, 3, "Database:", dbField);
        addRow(form, gbc, 4, "Username:", userField);

        styleField(passField);
        addRow(form, gbc, 5, "Password:", passField);

        root.add(form, BorderLayout.CENTER);

        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.RIGHT, 10, 0));
        buttons.setOpaque(false);

        JButton testSaveBtn = new JButton("Test & Save");
        styleBtn(testSaveBtn, new Color(59, 130, 246));
        testSaveBtn.addActionListener(e -> onTestAndSave(dbManager));

        JButton cancelBtn = new JButton("Close");
        styleBtn(cancelBtn, new Color(51, 65, 85));
        cancelBtn.addActionListener(e -> dispose());

        buttons.add(cancelBtn);
        buttons.add(testSaveBtn);
        root.add(buttons, BorderLayout.SOUTH);

        setContentPane(root);
    }

    private void onTestAndSave(DatabaseManager dbManager) {
        int port = 3306;
        try {
            port = Integer.parseInt(portField.getText().trim());
        } catch (NumberFormatException ignored) {
        }
        char[] pass = passField.getPassword();
        DbConfig next = new DbConfig(
                enabledCheck.isSelected(),
                hostField.getText().trim(),
                port,
                dbField.getText().trim(),
                userField.getText().trim(),
                pass
        );
        Arrays.fill(pass, '\0');

        try {
            boolean ok = dbManager.configureAndConnect(next, true);
            if (!next.isEnabled()) {
                next.save(dbManager.getConfigPath());
                JOptionPane.showMessageDialog(this, "MySQL disabled. Using local file audit log.",
                        "Saved", JOptionPane.INFORMATION_MESSAGE);
                dispose();
            } else if (ok) {
                JOptionPane.showMessageDialog(this,
                        "Connected to MySQL and verified schema in '" + next.getDatabase() + "'.\nSaved to "
                                + dbManager.getConfigPath(),
                        "MySQL Connected", JOptionPane.INFORMATION_MESSAGE);
                dispose();
            } else {
                JOptionPane.showMessageDialog(this,
                        "Could not connect to MySQL:\n" + dbManager.getLastError()
                                + "\n\nSecureFile will continue using the local file audit log.",
                        "Connection Failed", JOptionPane.WARNING_MESSAGE);
            }
        } catch (Exception ex) {
            JOptionPane.showMessageDialog(this, "Error saving configuration: " + ex.getMessage(),
                    "Error", JOptionPane.ERROR_MESSAGE);
        }
    }

    private static void addRow(JPanel panel, GridBagConstraints gbc, int row, String label, JTextField field) {
        gbc.gridx = 0;
        gbc.gridy = row;
        gbc.weightx = 0;
        JLabel lbl = new JLabel(label);
        lbl.setForeground(TEXT_MUTED);
        lbl.setFont(new Font("Segoe UI", Font.PLAIN, 12));
        panel.add(lbl, gbc);

        gbc.gridx = 1;
        gbc.weightx = 1;
        panel.add(field, gbc);
    }

    private static JTextField styledField() {
        JTextField f = new JTextField();
        styleField(f);
        return f;
    }

    private static void styleField(JTextField f) {
        f.setFont(new Font("Segoe UI", Font.PLAIN, 13));
        f.setOpaque(true);
        f.setBackground(BG_INPUT);
        f.setForeground(TEXT_LIGHT);
        f.setCaretColor(TEXT_LIGHT);
        f.setMinimumSize(new Dimension(200, 32));
        f.setPreferredSize(new Dimension(260, 32));
        f.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(BORDER_SUBTLE, 1),
                new EmptyBorder(4, 8, 4, 8)
        ));
    }

    private static void styleBtn(JButton btn, Color bg) {
        btn.setFont(new Font("Segoe UI", Font.BOLD, 12));
        btn.setBackground(bg);
        btn.setForeground(TEXT_LIGHT);
        btn.setFocusPainted(false);
        btn.setBorderPainted(false);
        btn.setOpaque(true);
        btn.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        btn.setBorder(new EmptyBorder(7, 14, 7, 14));
    }
}
