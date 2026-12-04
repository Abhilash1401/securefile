package com.securefile;

import com.securefile.ui.CliRunner;
import com.securefile.ui.DashboardFrame;

import javax.swing.SwingUtilities;
import javax.swing.UIManager;

/**
 * Application entry point for SecureFile.
 * Launches the Swing GUI by default when no CLI arguments are provided,
 * or delegates to {@link CliRunner} when CLI flags or {@code --cli} are passed.
 */
public final class Main {

    private Main() {
    }

    public static void main(String[] args) {
        if (args != null && args.length > 0) {
            int exitCode = new CliRunner().run(args);
            System.exit(exitCode);
            return;
        }

        SwingUtilities.invokeLater(() -> {
            try {
                UIManager.setLookAndFeel(UIManager.getSystemLookAndFeelClassName());
            } catch (Exception ignored) {
                // Fall back to default Swing Look & Feel
            }
            DashboardFrame frame = new DashboardFrame();
            frame.setVisible(true);
            frame.toFront();
            frame.requestFocus();
        });
    }
}
