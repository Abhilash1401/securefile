package com.securefile.ui;

import com.securefile.security.AccessValidator;

import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JDialog;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.SwingConstants;
import javax.swing.border.EmptyBorder;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Cursor;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.Frame;

/**
 * Modal Access Denied / Lock dialog displayed when authentication fails repeatedly
 * or access is denied by {@link AccessValidator}.
 */
public final class LockScreenDialog extends JDialog {

    private static final Color BG_DARK = new Color(15, 23, 42);
    private static final Color BG_BANNER = new Color(127, 29, 29);
    private static final Color TEXT_LIGHT = new Color(248, 250, 252);
    private static final Color TEXT_MUTED = new Color(203, 213, 225);

    private boolean unlocked;

    public LockScreenDialog(Frame owner, AccessValidator validator, String detailMessage) {
        super(owner, "SecureFile — Access Denied / Locked", true);
        setDefaultCloseOperation(DISPOSE_ON_CLOSE);
        setSize(480, 250);
        setLocationRelativeTo(owner);
        setResizable(false);

        JPanel root = new JPanel(new BorderLayout(12, 14));
        root.setBackground(BG_DARK);
        root.setBorder(new EmptyBorder(18, 20, 18, 20));

        JLabel title = new JLabel("ACCESS DENIED — SESSION LOCKED", SwingConstants.CENTER);
        title.setFont(new Font("Segoe UI", Font.BOLD, 15));
        title.setForeground(new Color(254, 202, 202));
        title.setOpaque(true);
        title.setBackground(BG_BANNER);
        title.setBorder(BorderFactory.createEmptyBorder(10, 12, 10, 12));
        root.add(title, BorderLayout.NORTH);

        String bodyText = String.format(
                "<html><div style='text-align:center;'>%s<br><br>Failed attempts: <b>%d / %d</b><br>"
                        + "Verify your credentials or key files before unlocking.</div></html>",
                escapeHtml(detailMessage),
                validator.getFailedAttempts(),
                validator.getMaxFailedAttempts()
        );
        JLabel body = new JLabel(bodyText, SwingConstants.CENTER);
        body.setFont(new Font("Segoe UI", Font.PLAIN, 13));
        body.setForeground(TEXT_MUTED);
        root.add(body, BorderLayout.CENTER);

        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.CENTER, 12, 0));
        buttons.setOpaque(false);

        JButton unlockBtn = new JButton("Unlock Session");
        styleButton(unlockBtn, new Color(59, 130, 246));
        unlockBtn.addActionListener(e -> {
            validator.unlock();
            unlocked = true;
            dispose();
        });

        JButton exitBtn = new JButton("Close");
        styleButton(exitBtn, new Color(51, 65, 85));
        exitBtn.addActionListener(e -> {
            unlocked = false;
            dispose();
        });

        buttons.add(unlockBtn);
        buttons.add(exitBtn);
        root.add(buttons, BorderLayout.SOUTH);

        setContentPane(root);
    }

    public boolean isUnlocked() {
        return unlocked;
    }

    private static void styleButton(JButton btn, Color bg) {
        btn.setFont(new Font("Segoe UI", Font.BOLD, 12));
        btn.setBackground(bg);
        btn.setForeground(TEXT_LIGHT);
        btn.setFocusPainted(false);
        btn.setBorderPainted(false);
        btn.setOpaque(true);
        btn.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        btn.setBorder(new EmptyBorder(8, 16, 8, 16));
    }

    private static String escapeHtml(String s) {
        if (s == null) {
            return "";
        }
        return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;");
    }
}
