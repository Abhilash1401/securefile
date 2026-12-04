package com.securefile.ui;

import com.securefile.audit.AuditEvent;
import com.securefile.audit.AuditRepository;
import com.securefile.crypto.CryptoEngineFactory;
import com.securefile.crypto.CryptoStrategy;
import com.securefile.db.DatabaseManager;
import com.securefile.model.CryptoRequest;
import com.securefile.model.OperationResult;
import com.securefile.security.AccessValidator;
import com.securefile.security.KeyManager;

import javax.crypto.AEADBadTagException;
import javax.crypto.BadPaddingException;
import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.ButtonGroup;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JDialog;
import javax.swing.JFileChooser;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JPasswordField;
import javax.swing.JProgressBar;
import javax.swing.JScrollPane;
import javax.swing.JTable;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.JToggleButton;
import javax.swing.SwingConstants;
import javax.swing.SwingWorker;
import javax.swing.border.EmptyBorder;
import javax.swing.table.DefaultTableModel;
import java.awt.BorderLayout;
import java.awt.CardLayout;
import java.awt.Color;
import java.awt.Cursor;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.awt.RenderingHints;
import java.awt.Toolkit;
import java.awt.datatransfer.StringSelection;
import java.io.IOException;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.Arrays;
import java.util.List;

/**
 * Professional Swing desktop dashboard for SecureFile encryption, decryption,
 * RSA key pair generation, integrity verification, and audit log inspection.
 */
public final class DashboardFrame extends JFrame {

    private static final String CARD_AES = "AES_GCM";
    private static final String CARD_RSA = "RSA_HYBRID";

    // Palette (Modern Slate Security Theme)
    private static final Color BG_WINDOW = new Color(15, 23, 42);      // #0F172A
    private static final Color BG_CARD = new Color(30, 41, 59);        // #1E293B
    private static final Color BG_INPUT = new Color(15, 23, 42);       // #0F172A
    private static final Color BORDER_SUBTLE = new Color(51, 65, 85);  // #334155
    private static final Color TEXT_PRIMARY = new Color(248, 250, 252);// #F8FAFC
    private static final Color TEXT_MUTED = new Color(148, 163, 184);  // #94A3B8
    private static final Color ACCENT_BLUE = new Color(59, 130, 246);  // #3B82F6
    private static final Color ACCENT_BLUE_HOVER = new Color(37, 99, 235);
    private static final Color ACCENT_EMERALD = new Color(16, 185, 129);
    private static final Color ACCENT_RED = new Color(239, 68, 68);
    private static final Color BTN_SECONDARY = new Color(51, 65, 85);
    private static final Color BTN_SECONDARY_HOVER = new Color(71, 85, 105);

    private static final Font FONT_TITLE = new Font("Segoe UI", Font.BOLD, 20);
    private static final Font FONT_SUBTITLE = new Font("Segoe UI", Font.PLAIN, 12);
    private static final Font FONT_SECTION = new Font("Segoe UI", Font.BOLD, 13);
    private static final Font FONT_LABEL = new Font("Segoe UI", Font.PLAIN, 12);
    private static final Font FONT_INPUT = new Font("Segoe UI", Font.PLAIN, 13);
    private static final Font FONT_MONO = new Font("Consolas", Font.PLAIN, 12);

    private final AccessValidator accessValidator = new AccessValidator();
    private final DatabaseManager databaseManager = new DatabaseManager();
    private final AuditRepository auditRepository = new AuditRepository(AuditRepository.DEFAULT_LOG_PATH, databaseManager);

    private final SegmentToggleButton encryptToggle = new SegmentToggleButton("ENCRYPT", true);
    private final SegmentToggleButton decryptToggle = new SegmentToggleButton("DECRYPT", false);
    private final JComboBox<CryptoRequest.Algorithm> algCombo = new JComboBox<>(CryptoRequest.Algorithm.values());
    private final JLabel algHintLabel = new JLabel();

    private final JTextField inputField = createStyledTextField();
    private final JTextField outputField = createStyledTextField();
    private final JCheckBox overwriteCheck = new JCheckBox("Overwrite existing output file");

    private final CardLayout credentialCards = new CardLayout();
    private final JPanel credentialPanel = new JPanel(credentialCards);
    private final JPasswordField passphraseField = new JPasswordField();
    private final JCheckBox showPassCheck = new JCheckBox("Show");
    private final JTextField publicKeyField = createStyledTextField();
    private final JTextField privateKeyField = createStyledTextField();

    private final JLabel sessionBadge = new JLabel();
    private final JLabel dbBadge = new JLabel();
    private final JProgressBar progressBar = new JProgressBar();
    private final JTextField sha256Field = createStyledTextField();
    private final JTextArea statusArea = new JTextArea(6, 50);

    private final ModernButton executeButton = new ModernButton("Encrypt File", ACCENT_BLUE, ACCENT_BLUE_HOVER, TEXT_PRIMARY);
    private final ModernButton auditButton = new ModernButton("Audit Log", BTN_SECONDARY, BTN_SECONDARY_HOVER, TEXT_PRIMARY);
    private final ModernButton dbSettingsButton = new ModernButton("DB Settings", BTN_SECONDARY, BTN_SECONDARY_HOVER, TEXT_PRIMARY);
    private final ModernButton clearButton = new ModernButton("Clear", BTN_SECONDARY, BTN_SECONDARY_HOVER, TEXT_PRIMARY);

    private char defaultEchoChar;

    public DashboardFrame() {
        super("SecureFile — File Encryption & Decryption Utility");
        setDefaultCloseOperation(EXIT_ON_CLOSE);
        setMinimumSize(new Dimension(640, 480));

        initLayout();
        boolean dbOk = databaseManager.initialize();
        updateSessionBadge();
        updateDbBadge();
        updateModeAndAlgorithmUi();
        if (dbOk) {
            appendStatus("MySQL connected (" + databaseManager.getConfig().getHost()
                    + ":" + databaseManager.getConfig().getPort()
                    + "/" + databaseManager.getConfig().getDatabase() + ").");
        } else {
            appendStatus("MySQL offline (" + databaseManager.getLastError()
                    + "). Using local file log. Click 'DB Settings' to configure MySQL.");
        }

        pack();
        setSize(860, 660);
        setLocationRelativeTo(null);
    }

    private void initLayout() {
        JPanel root = new JPanel(new BorderLayout(0, 14));
        root.setBackground(BG_WINDOW);
        root.setBorder(new EmptyBorder(18, 22, 18, 22));

        root.add(buildHeader(), BorderLayout.NORTH);

        JPanel body = new JPanel();
        body.setOpaque(false);
        body.setLayout(new BoxLayout(body, BoxLayout.Y_AXIS));

        body.add(buildConfigCard());
        body.add(Box.createVerticalStrut(12));
        body.add(buildFilesCard());
        body.add(Box.createVerticalStrut(12));
        body.add(buildCredentialsCard());
        body.add(Box.createVerticalStrut(12));
        body.add(buildStatusCard());

        JScrollPane bodyScroll = new JScrollPane(body);
        bodyScroll.setBorder(null);
        bodyScroll.setOpaque(false);
        bodyScroll.getViewport().setOpaque(true);
        bodyScroll.getViewport().setBackground(BG_WINDOW);
        bodyScroll.setHorizontalScrollBarPolicy(JScrollPane.HORIZONTAL_SCROLLBAR_NEVER);
        bodyScroll.setVerticalScrollBarPolicy(JScrollPane.VERTICAL_SCROLLBAR_AS_NEEDED);
        bodyScroll.getVerticalScrollBar().setUnitIncrement(16);

        root.add(bodyScroll, BorderLayout.CENTER);
        root.add(buildFooter(), BorderLayout.SOUTH);

        setContentPane(root);
    }

    private JPanel buildHeader() {
        JPanel header = new JPanel(new BorderLayout(12, 0));
        header.setOpaque(false);
        header.setBorder(new EmptyBorder(0, 2, 6, 2));

        JPanel left = new JPanel();
        left.setOpaque(false);
        left.setLayout(new BoxLayout(left, BoxLayout.Y_AXIS));

        JLabel title = new JLabel("SecureFile");
        title.setFont(FONT_TITLE);
        title.setForeground(TEXT_PRIMARY);

        JLabel subtitle = new JLabel("Zero-Dependency Java Cryptographic Utility  •  8192-Byte Chunked Streaming");
        subtitle.setFont(FONT_SUBTITLE);
        subtitle.setForeground(TEXT_MUTED);

        left.add(title);
        left.add(Box.createVerticalStrut(2));
        left.add(subtitle);

        sessionBadge.setFont(new Font("Segoe UI", Font.BOLD, 11));
        sessionBadge.setOpaque(true);
        sessionBadge.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(BORDER_SUBTLE, 1),
                new EmptyBorder(6, 12, 6, 12)
        ));

        dbBadge.setFont(new Font("Segoe UI", Font.BOLD, 11));
        dbBadge.setOpaque(true);
        dbBadge.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        dbBadge.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(BORDER_SUBTLE, 1),
                new EmptyBorder(6, 12, 6, 12)
        ));
        dbBadge.addMouseListener(new java.awt.event.MouseAdapter() {
            @Override
            public void mouseClicked(java.awt.event.MouseEvent e) {
                onDbSettings();
            }
        });

        JPanel right = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 4));
        right.setOpaque(false);
        right.add(dbBadge);
        right.add(sessionBadge);

        header.add(left, BorderLayout.WEST);
        header.add(right, BorderLayout.EAST);
        return header;
    }

    private JPanel buildConfigCard() {
        RoundedPanel card = new RoundedPanel(BG_CARD, BORDER_SUBTLE);
        card.setLayout(new GridBagLayout());
        card.setBorder(new EmptyBorder(14, 16, 14, 16));

        GridBagConstraints gbc = baseGbc();

        gbc.gridx = 0;
        gbc.gridy = 0;
        gbc.weightx = 0;
        card.add(createLabel("Operation Mode"), gbc);

        JPanel segmentPanel = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
        segmentPanel.setOpaque(false);
        ButtonGroup group = new ButtonGroup();
        group.add(encryptToggle);
        group.add(decryptToggle);
        segmentPanel.add(encryptToggle);
        segmentPanel.add(decryptToggle);

        encryptToggle.addActionListener(e -> updateModeAndAlgorithmUi());
        decryptToggle.addActionListener(e -> updateModeAndAlgorithmUi());

        gbc.gridx = 1;
        gbc.weightx = 1;
        card.add(segmentPanel, gbc);

        gbc.gridx = 2;
        gbc.weightx = 0;
        card.add(createLabel("Cipher Engine"), gbc);

        algCombo.setFont(FONT_INPUT);
        algCombo.setPreferredSize(new Dimension(260, 32));
        algCombo.addActionListener(e -> updateModeAndAlgorithmUi());

        gbc.gridx = 3;
        gbc.weightx = 1;
        card.add(algCombo, gbc);

        gbc.gridx = 1;
        gbc.gridy = 1;
        gbc.gridwidth = 3;
        algHintLabel.setFont(FONT_SUBTITLE);
        algHintLabel.setForeground(TEXT_MUTED);
        card.add(algHintLabel, gbc);

        return card;
    }

    private JPanel buildFilesCard() {
        RoundedPanel card = new RoundedPanel(BG_CARD, BORDER_SUBTLE);
        card.setLayout(new GridBagLayout());
        card.setBorder(new EmptyBorder(14, 16, 14, 16));

        GridBagConstraints gbc = baseGbc();

        gbc.gridx = 0;
        gbc.gridy = 0;
        gbc.weightx = 0;
        card.add(createLabel("Input File"), gbc);

        gbc.gridx = 1;
        gbc.weightx = 1;
        card.add(inputField, gbc);

        gbc.gridx = 2;
        gbc.weightx = 0;
        ModernButton browseIn = new ModernButton("Browse...", BTN_SECONDARY, BTN_SECONDARY_HOVER, TEXT_PRIMARY);
        browseIn.addActionListener(e -> chooseInputFile());
        card.add(browseIn, gbc);

        gbc.gridx = 0;
        gbc.gridy = 1;
        gbc.weightx = 0;
        card.add(createLabel("Output File"), gbc);

        gbc.gridx = 1;
        gbc.weightx = 1;
        card.add(outputField, gbc);

        gbc.gridx = 2;
        gbc.weightx = 0;
        ModernButton browseOut = new ModernButton("Browse...", BTN_SECONDARY, BTN_SECONDARY_HOVER, TEXT_PRIMARY);
        browseOut.addActionListener(e -> chooseFile(outputField, false));
        card.add(browseOut, gbc);

        gbc.gridx = 1;
        gbc.gridy = 2;
        gbc.gridwidth = 2;
        overwriteCheck.setOpaque(false);
        overwriteCheck.setForeground(TEXT_MUTED);
        overwriteCheck.setFont(FONT_LABEL);
        card.add(overwriteCheck, gbc);

        return card;
    }

    private JPanel buildCredentialsCard() {
        RoundedPanel wrapper = new RoundedPanel(BG_CARD, BORDER_SUBTLE);
        wrapper.setLayout(new BorderLayout(0, 8));
        wrapper.setBorder(new EmptyBorder(14, 16, 14, 16));

        JLabel header = new JLabel("Credentials & Key Material");
        header.setFont(FONT_SECTION);
        header.setForeground(TEXT_PRIMARY);
        wrapper.add(header, BorderLayout.NORTH);

        credentialPanel.setOpaque(false);
        credentialPanel.add(buildAesCard(), CARD_AES);
        credentialPanel.add(buildRsaCard(), CARD_RSA);
        wrapper.add(credentialPanel, BorderLayout.CENTER);

        return wrapper;
    }

    private JPanel buildAesCard() {
        JPanel panel = new JPanel(new GridBagLayout());
        panel.setOpaque(false);
        GridBagConstraints gbc = baseGbc();

        gbc.gridx = 0;
        gbc.gridy = 0;
        gbc.weightx = 0;
        panel.add(createLabel("Passphrase"), gbc);

        styleTextField(passphraseField);
        defaultEchoChar = passphraseField.getEchoChar();

        gbc.gridx = 1;
        gbc.weightx = 1;
        panel.add(passphraseField, gbc);

        showPassCheck.setOpaque(false);
        showPassCheck.setForeground(TEXT_MUTED);
        showPassCheck.setFont(FONT_LABEL);
        showPassCheck.addActionListener(e ->
                passphraseField.setEchoChar(showPassCheck.isSelected() ? (char) 0 : defaultEchoChar));

        gbc.gridx = 2;
        gbc.weightx = 0;
        panel.add(showPassCheck, gbc);

        return panel;
    }

    private JPanel buildRsaCard() {
        JPanel panel = new JPanel(new GridBagLayout());
        panel.setOpaque(false);
        GridBagConstraints gbc = baseGbc();

        gbc.gridx = 0;
        gbc.gridy = 0;
        gbc.weightx = 0;
        panel.add(createLabel("Public Key (PEM)"), gbc);

        gbc.gridx = 1;
        gbc.weightx = 1;
        panel.add(publicKeyField, gbc);

        gbc.gridx = 2;
        gbc.weightx = 0;
        ModernButton browsePub = new ModernButton("Browse...", BTN_SECONDARY, BTN_SECONDARY_HOVER, TEXT_PRIMARY);
        browsePub.addActionListener(e -> chooseFile(publicKeyField, true));
        panel.add(browsePub, gbc);

        gbc.gridx = 0;
        gbc.gridy = 1;
        gbc.weightx = 0;
        panel.add(createLabel("Private Key (PEM)"), gbc);

        gbc.gridx = 1;
        gbc.weightx = 1;
        panel.add(privateKeyField, gbc);

        gbc.gridx = 2;
        gbc.weightx = 0;
        ModernButton browsePriv = new ModernButton("Browse...", BTN_SECONDARY, BTN_SECONDARY_HOVER, TEXT_PRIMARY);
        browsePriv.addActionListener(e -> chooseFile(privateKeyField, true));
        panel.add(browsePriv, gbc);

        gbc.gridx = 1;
        gbc.gridy = 2;
        gbc.weightx = 0;
        ModernButton genBtn = new ModernButton("Generate RSA-2048 Key Pair...", BTN_SECONDARY, BTN_SECONDARY_HOVER, TEXT_PRIMARY);
        genBtn.addActionListener(e -> onGenerateRsaKeys());
        panel.add(genBtn, gbc);

        return panel;
    }

    private JPanel buildStatusCard() {
        RoundedPanel card = new RoundedPanel(BG_CARD, BORDER_SUBTLE);
        card.setLayout(new BorderLayout(0, 10));
        card.setBorder(new EmptyBorder(14, 16, 14, 16));

        JPanel topRow = new JPanel(new BorderLayout(10, 0));
        topRow.setOpaque(false);
        JLabel title = new JLabel("Execution Status & Integrity Digest");
        title.setFont(FONT_SECTION);
        title.setForeground(TEXT_PRIMARY);

        progressBar.setPreferredSize(new Dimension(180, 12));
        progressBar.setVisible(false);
        progressBar.setIndeterminate(true);

        topRow.add(title, BorderLayout.WEST);
        topRow.add(progressBar, BorderLayout.EAST);

        statusArea.setEditable(false);
        statusArea.setFont(FONT_MONO);
        statusArea.setBackground(BG_INPUT);
        statusArea.setForeground(TEXT_PRIMARY);
        statusArea.setCaretColor(TEXT_PRIMARY);
        statusArea.setBorder(new EmptyBorder(8, 10, 8, 10));
        statusArea.setLineWrap(true);
        statusArea.setWrapStyleWord(true);

        JScrollPane scroll = new JScrollPane(statusArea);
        scroll.setBorder(BorderFactory.createLineBorder(BORDER_SUBTLE, 1));
        scroll.setPreferredSize(new Dimension(700, 140));
        scroll.setMinimumSize(new Dimension(400, 110));
        scroll.getVerticalScrollBar().setUnitIncrement(16);

        JPanel shaRow = new JPanel(new GridBagLayout());
        shaRow.setOpaque(false);
        GridBagConstraints gbc = baseGbc();
        gbc.insets = new Insets(2, 0, 0, 8);
        gbc.gridx = 0;
        gbc.gridy = 0;
        gbc.weightx = 0;
        shaRow.add(createLabel("Output SHA-256"), gbc);

        sha256Field.setEditable(false);
        sha256Field.setFont(FONT_MONO);
        gbc.gridx = 1;
        gbc.weightx = 1;
        shaRow.add(sha256Field, gbc);

        ModernButton copyShaBtn = new ModernButton("Copy Digest", BTN_SECONDARY, BTN_SECONDARY_HOVER, TEXT_PRIMARY);
        copyShaBtn.addActionListener(e -> {
            String hex = sha256Field.getText().trim();
            if (!hex.isEmpty()) {
                Toolkit.getDefaultToolkit().getSystemClipboard().setContents(new StringSelection(hex), null);
                appendStatus("Copied SHA-256 digest to clipboard.");
            }
        });
        gbc.gridx = 2;
        gbc.weightx = 0;
        gbc.insets = new Insets(2, 0, 0, 0);
        shaRow.add(copyShaBtn, gbc);

        card.add(topRow, BorderLayout.NORTH);
        card.add(scroll, BorderLayout.CENTER);
        card.add(shaRow, BorderLayout.SOUTH);
        return card;
    }

    private JPanel buildFooter() {
        JPanel footer = new JPanel(new BorderLayout());
        footer.setOpaque(false);

        JPanel left = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 0));
        left.setOpaque(false);
        auditButton.addActionListener(e -> onViewAuditLog());
        dbSettingsButton.addActionListener(e -> onDbSettings());
        clearButton.addActionListener(e -> {
            statusArea.setText("");
            sha256Field.setText("");
        });
        left.add(auditButton);
        left.add(dbSettingsButton);
        left.add(clearButton);

        JPanel right = new JPanel(new FlowLayout(FlowLayout.RIGHT, 0, 0));
        right.setOpaque(false);
        executeButton.setPreferredSize(new Dimension(170, 38));
        executeButton.addActionListener(e -> onExecute());
        right.add(executeButton);

        footer.add(left, BorderLayout.WEST);
        footer.add(right, BorderLayout.EAST);
        return footer;
    }

    private void updateModeAndAlgorithmUi() {
        boolean isEncrypt = encryptToggle.isSelected();
        executeButton.setText(isEncrypt ? "Encrypt File" : "Decrypt File");

        encryptToggle.setBackground(isEncrypt ? ACCENT_BLUE : BTN_SECONDARY);
        decryptToggle.setBackground(!isEncrypt ? ACCENT_BLUE : BTN_SECONDARY);

        CryptoRequest.Algorithm selected = (CryptoRequest.Algorithm) algCombo.getSelectedItem();
        boolean isRsa = selected == CryptoRequest.Algorithm.RSA_HYBRID;
        credentialCards.show(credentialPanel, isRsa ? CARD_RSA : CARD_AES);
        algHintLabel.setText(isRsa
                ? "Generates a fresh 256-bit AES key per file and wraps it using RSA-2048 OAEP-SHA256."
                : "Derives a 256-bit AES key via PBKDF2-HMAC-SHA256 (120,000 iterations) with 12-byte IV & GCM tag.");
    }

    private void updateSessionBadge() {
        if (accessValidator.isLocked()) {
            sessionBadge.setText("LOCKED  (" + accessValidator.getFailedAttempts() + "/" + accessValidator.getMaxFailedAttempts() + ")");
            sessionBadge.setBackground(new Color(127, 29, 29));
            sessionBadge.setForeground(new Color(254, 202, 202));
        } else {
            sessionBadge.setText("SESSION READY  •  FAILURES: " + accessValidator.getFailedAttempts() + "/" + accessValidator.getMaxFailedAttempts());
            sessionBadge.setBackground(new Color(6, 78, 59));
            sessionBadge.setForeground(new Color(167, 243, 208));
        }
    }

    private void chooseInputFile() {
        chooseFile(inputField, true);
        String in = inputField.getText().trim();
        if (!in.isEmpty() && outputField.getText().trim().isEmpty()) {
            if (encryptToggle.isSelected()) {
                outputField.setText(in + ".enc");
            } else if (in.endsWith(".enc") && in.length() > 4) {
                outputField.setText(in.substring(0, in.length() - 4) + ".dec");
            } else {
                outputField.setText(in + ".dec");
            }
        }
    }

    private void chooseFile(JTextField target, boolean openDialog) {
        JFileChooser chooser = new JFileChooser();
        int result = openDialog ? chooser.showOpenDialog(this) : chooser.showSaveDialog(this);
        if (result == JFileChooser.APPROVE_OPTION && chooser.getSelectedFile() != null) {
            target.setText(chooser.getSelectedFile().getAbsolutePath());
        }
    }

    private void onGenerateRsaKeys() {
        JFileChooser chooser = new JFileChooser();
        chooser.setFileSelectionMode(JFileChooser.DIRECTORIES_ONLY);
        chooser.setDialogTitle("Select Directory for RSA-2048 Key Pair");
        if (chooser.showSaveDialog(this) != JFileChooser.APPROVE_OPTION || chooser.getSelectedFile() == null) {
            return;
        }
        Path dir = chooser.getSelectedFile().toPath();
        try {
            KeyPair kp = KeyManager.generateRsaKeyPair();
            Path pubPath = dir.resolve("securefile_public.pem");
            Path privPath = dir.resolve("securefile_private.pem");
            KeyManager.savePublicKey(kp.getPublic(), pubPath);
            KeyManager.savePrivateKey(kp.getPrivate(), privPath);
            publicKeyField.setText(pubPath.toAbsolutePath().toString());
            privateKeyField.setText(privPath.toAbsolutePath().toString());
            databaseManager.recordRsaKeyPair("rsa-2048-" + System.currentTimeMillis(), pubPath, privPath);
            appendStatus("Generated RSA-2048 key pair:\n  Public:  " + pubPath + "\n  Private: " + privPath);
        } catch (Exception ex) {
            JOptionPane.showMessageDialog(this, "Failed to generate RSA keys: " + ex.getMessage(),
                    "Key Generation Error", JOptionPane.ERROR_MESSAGE);
        }
    }

    private void onExecute() {
        if (accessValidator.isLocked()) {
            showLockDialog("Session is currently locked.");
            return;
        }

        CryptoRequest.Mode mode = encryptToggle.isSelected() ? CryptoRequest.Mode.ENCRYPT : CryptoRequest.Mode.DECRYPT;
        CryptoRequest.Algorithm algorithm = (CryptoRequest.Algorithm) algCombo.getSelectedItem();
        String inText = inputField.getText().trim();
        String outText = outputField.getText().trim();

        Path inputPath = inText.isEmpty() ? null : Path.of(inText);
        Path outputPath = outText.isEmpty() ? null : Path.of(outText);
        char[] passphrase = passphraseField.getPassword();
        passphraseField.setText("");

        executeButton.setEnabled(false);
        progressBar.setVisible(true);
        appendStatus("Starting " + mode + " (" + algorithm.getDisplayName() + ")...");

        SwingWorker<OperationResult, Void> worker = new SwingWorker<>() {
            private Exception error;

            @Override
            protected OperationResult doInBackground() {
                CryptoRequest request = null;
                try {
                    PublicKey pub = null;
                    PrivateKey priv = null;
                    if (algorithm == CryptoRequest.Algorithm.RSA_HYBRID) {
                        if (mode == CryptoRequest.Mode.ENCRYPT && !publicKeyField.getText().trim().isEmpty()) {
                            pub = KeyManager.loadPublicKey(Path.of(publicKeyField.getText().trim()));
                        } else if (mode == CryptoRequest.Mode.DECRYPT && !privateKeyField.getText().trim().isEmpty()) {
                            priv = KeyManager.loadPrivateKey(Path.of(privateKeyField.getText().trim()));
                        }
                    }

                    request = CryptoRequest.builder()
                            .mode(mode)
                            .algorithm(algorithm)
                            .inputPath(inputPath)
                            .outputPath(outputPath)
                            .passphrase(passphrase)
                            .rsaPublicKey(pub)
                            .rsaPrivateKey(priv)
                            .overwrite(overwriteCheck.isSelected())
                            .build();

                    accessValidator.validateAll(request);
                    CryptoStrategy strategy = CryptoEngineFactory.getStrategy(algorithm);
                    OperationResult result = strategy.execute(request);
                    accessValidator.recordAuthSuccess();

                    auditRepository.record(AuditEvent.success(
                            mode, algorithm, inputPath, outputPath, result.getSha256Hex(), result.getMessage()
                    ));
                    return result;
                } catch (Exception ex) {
                    error = ex;
                    if (isAuthFailure(ex)) {
                        accessValidator.recordAuthFailure();
                    }
                    try {
                        auditRepository.record(AuditEvent.failure(
                                mode, algorithm, inputPath, outputPath, ex.getMessage()
                        ));
                    } catch (IOException ignored) {
                        // Best-effort audit logging
                    }
                    return null;
                } finally {
                    Arrays.fill(passphrase, '\0');
                    if (request != null) {
                        request.wipeSecrets();
                    }
                }
            }

            @Override
            protected void done() {
                executeButton.setEnabled(true);
                progressBar.setVisible(false);
                updateSessionBadge();
                try {
                    OperationResult result = get();
                    if (result != null && result.isSuccess()) {
                        sha256Field.setText(result.getSha256Hex());
                        appendStatus(String.format(
                                "SUCCESS (%d ms) -> %s",
                                result.getDurationMs(), result.getOutputPath()
                        ));
                    } else if (error != null) {
                        appendStatus("FAILURE: " + error.getMessage());
                        if (accessValidator.isLocked() || error instanceof AccessValidator.AccessDeniedException) {
                            showLockDialog(error.getMessage());
                        } else {
                            JOptionPane.showMessageDialog(
                                    DashboardFrame.this,
                                    error.getMessage(),
                                    "Operation Failed",
                                    JOptionPane.ERROR_MESSAGE
                            );
                        }
                    }
                } catch (Exception ex) {
                    appendStatus("FAILURE: " + ex.getMessage());
                }
            }
        };
        worker.execute();
    }

    private void updateDbBadge() {
        if (databaseManager.isConnected()) {
            dbBadge.setText("MYSQL: CONNECTED");
            dbBadge.setBackground(new Color(30, 58, 138));
            dbBadge.setForeground(new Color(191, 219, 254));
            dbBadge.setToolTipText("Connected to " + databaseManager.getConfig().getHost()
                    + ":" + databaseManager.getConfig().getPort()
                    + "/" + databaseManager.getConfig().getDatabase());
        } else {
            dbBadge.setText("DB: FILE LOG FALLBACK");
            dbBadge.setBackground(new Color(51, 65, 85));
            dbBadge.setForeground(TEXT_MUTED);
            dbBadge.setToolTipText("MySQL offline (" + databaseManager.getLastError()
                    + "). Click 'DB Settings' to configure local MySQL.");
        }
    }

    private void onDbSettings() {
        DbSettingsDialog dialog = new DbSettingsDialog(this, databaseManager);
        dialog.setVisible(true);
        updateDbBadge();
        if (databaseManager.isConnected()) {
            appendStatus("Connected to local MySQL (" + databaseManager.getConfig().getHost()
                    + ":" + databaseManager.getConfig().getPort()
                    + "/" + databaseManager.getConfig().getDatabase() + ").");
        }
    }

    private void showLockDialog(String message) {
        LockScreenDialog dialog = new LockScreenDialog(this, accessValidator, message);
        dialog.setVisible(true);
        updateSessionBadge();
        if (dialog.isUnlocked()) {
            appendStatus("Session unlocked by user.");
        }
    }

    private void onViewAuditLog() {
        try {
            List<String> lines = auditRepository.readAllLines();
            String[] columns = {"Timestamp", "Status", "Mode", "Algorithm", "Details"};
            DefaultTableModel model = new DefaultTableModel(columns, 0) {
                @Override
                public boolean isCellEditable(int row, int column) {
                    return false;
                }
            };

            for (String line : lines) {
                String[] parts = line.split("\\s*\\|\\s*", 5);
                if (parts.length == 5) {
                    model.addRow(parts);
                } else {
                    model.addRow(new String[]{"-", "-", "-", "-", line});
                }
            }

            JTable table = new JTable(model);
            table.setFillsViewportHeight(true);
            table.setRowHeight(24);
            table.setFont(FONT_MONO);
            table.getColumnModel().getColumn(0).setPreferredWidth(175);
            table.getColumnModel().getColumn(1).setPreferredWidth(75);
            table.getColumnModel().getColumn(2).setPreferredWidth(80);
            table.getColumnModel().getColumn(3).setPreferredWidth(95);
            table.getColumnModel().getColumn(4).setPreferredWidth(420);

            JDialog dialog = new JDialog(this, "Audit Log — " + auditRepository.getLogFilePath(), true);
            dialog.setSize(880, 420);
            dialog.setLocationRelativeTo(this);
            JScrollPane tableScroll = new JScrollPane(table);
            tableScroll.getVerticalScrollBar().setUnitIncrement(16);
            dialog.add(tableScroll);
            dialog.setVisible(true);
        } catch (IOException ex) {
            JOptionPane.showMessageDialog(this, "Unable to read audit log: " + ex.getMessage(),
                    "Audit Log Error", JOptionPane.ERROR_MESSAGE);
        }
    }

    private void appendStatus(String message) {
        statusArea.append(message + System.lineSeparator());
        statusArea.setCaretPosition(statusArea.getDocument().getLength());
    }

    private static boolean isAuthFailure(Throwable ex) {
        Throwable cur = ex;
        while (cur != null) {
            if (cur instanceof AEADBadTagException || cur instanceof BadPaddingException) {
                return true;
            }
            cur = cur.getCause();
        }
        return false;
    }

    private static GridBagConstraints baseGbc() {
        GridBagConstraints gbc = new GridBagConstraints();
        gbc.insets = new Insets(5, 6, 5, 6);
        gbc.fill = GridBagConstraints.HORIZONTAL;
        gbc.anchor = GridBagConstraints.WEST;
        return gbc;
    }

    private static JLabel createLabel(String text) {
        JLabel label = new JLabel(text);
        label.setFont(FONT_LABEL);
        label.setForeground(TEXT_MUTED);
        return label;
    }

    private static JTextField createStyledTextField() {
        JTextField field = new JTextField();
        styleTextField(field);
        return field;
    }

    private static void styleTextField(JTextField field) {
        field.setFont(FONT_INPUT);
        field.setOpaque(true);
        field.setBackground(BG_INPUT);
        field.setForeground(TEXT_PRIMARY);
        field.setCaretColor(TEXT_PRIMARY);
        field.setMinimumSize(new Dimension(180, 34));
        field.setPreferredSize(new Dimension(280, 34));
        field.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(BORDER_SUBTLE, 1),
                new EmptyBorder(4, 10, 4, 10)
        ));
    }

    private static final class SegmentToggleButton extends JToggleButton {
        SegmentToggleButton(String text, boolean selected) {
            super(text, selected);
            setFont(new Font("Segoe UI", Font.BOLD, 12));
            setForeground(TEXT_PRIMARY);
            setFocusPainted(false);
            setBorderPainted(false);
            setContentAreaFilled(false);
            setOpaque(false);
            setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
            setPreferredSize(new Dimension(108, 34));
            setMinimumSize(new Dimension(108, 34));
        }

        @Override
        protected void paintComponent(Graphics g) {
            Graphics2D g2 = (Graphics2D) g.create();
            g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            g2.setColor(isSelected() ? ACCENT_BLUE : BTN_SECONDARY);
            g2.fillRoundRect(0, 0, getWidth(), getHeight(), 8, 8);
            g2.dispose();
            super.paintComponent(g);
        }
    }

    private static final class RoundedPanel extends JPanel {
        private final Color fillColor;
        private final Color borderColor;

        RoundedPanel(Color fillColor, Color borderColor) {
            this.fillColor = fillColor;
            this.borderColor = borderColor;
            setOpaque(false);
        }

        @Override
        protected void paintComponent(Graphics g) {
            Graphics2D g2 = (Graphics2D) g.create();
            g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            g2.setColor(fillColor);
            g2.fillRoundRect(0, 0, getWidth() - 1, getHeight() - 1, 12, 12);
            g2.setColor(borderColor);
            g2.drawRoundRect(0, 0, getWidth() - 1, getHeight() - 1, 12, 12);
            g2.dispose();
            super.paintComponent(g);
        }
    }

    private static final class ModernButton extends JButton {
        private final Color normalColor;
        private final Color hoverColor;
        private boolean hovered;

        ModernButton(String text, Color normalColor, Color hoverColor, Color fg) {
            super(text);
            this.normalColor = normalColor;
            this.hoverColor = hoverColor;
            setForeground(fg);
            setFont(new Font("Segoe UI", Font.BOLD, 12));
            setFocusPainted(false);
            setBorderPainted(false);
            setContentAreaFilled(false);
            setOpaque(false);
            setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
            setBorder(new EmptyBorder(7, 14, 7, 14));
            setHorizontalAlignment(SwingConstants.CENTER);

            addMouseListener(new java.awt.event.MouseAdapter() {
                @Override
                public void mouseEntered(java.awt.event.MouseEvent e) {
                    hovered = true;
                    repaint();
                }

                @Override
                public void mouseExited(java.awt.event.MouseEvent e) {
                    hovered = false;
                    repaint();
                }
            });
        }

        @Override
        protected void paintComponent(Graphics g) {
            Graphics2D g2 = (Graphics2D) g.create();
            g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            Color fill = !isEnabled() ? normalColor.darker() : (hovered ? hoverColor : normalColor);
            g2.setColor(fill);
            g2.fillRoundRect(0, 0, getWidth(), getHeight(), 8, 8);
            g2.dispose();
            super.paintComponent(g);
        }
    }
}
