package com.oyesofede.passmanagere;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.DialogInterface;
import android.os.Bundle;
import android.text.InputType;
import android.view.View;
import android.view.ViewGroup;
import android.widget.AdapterView;
import android.widget.ArrayAdapter;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ListView;
import android.widget.TextView;
import android.widget.Toast;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import javax.crypto.Cipher;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

public class MainActivity extends Activity {

    private static final String MAGIC = "PVLT0001";
    private static final int SALT_LEN = 16;
    private static final int IV_LEN = 12;
    private static final int PBKDF2_ITERATIONS = 120000;

    private static class Entry {
        String site;
        String username;
        String password;
    }

    private File vaultFile;
    private byte[] salt;
    private byte[] key;

    private final List<Entry> entries = new ArrayList<Entry>();
    private final List<String> labels = new ArrayList<String>();

    private ArrayAdapter<String> adapter;
    private ListView listView;
    private EditText siteInput;
    private EditText userInput;
    private EditText passInput;
    private TextView status;
    private int selected = -1;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        vaultFile = new File(getFilesDir(), "vault.dat");
        buildUi();

        if (vaultFile.exists())
            showUnlockDialog(null);
        else
            showCreateDialog();
    }

    private int dp(int value) {
        return (int) (value * getResources().getDisplayMetrics().density + 0.5f);
    }

    private void buildUi() {
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(dp(16), dp(12), dp(16), dp(16));

        status = new TextView(this);
        status.setText("Vault is locked.");
        status.setTextSize(14);
        root.addView(status, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT));

        listView = new ListView(this);
        LinearLayout.LayoutParams listParams = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f);
        listParams.topMargin = dp(8);
        root.addView(listView, listParams);

        adapter = new ArrayAdapter<String>(this,
                android.R.layout.simple_list_item_1, labels);
        listView.setAdapter(adapter);
        listView.setOnItemClickListener(new AdapterView.OnItemClickListener() {
            @Override
            public void onItemClick(AdapterView<?> parent, View view, int position, long id) {
                selected = position;
                Entry e = entries.get(position);
                ClipboardManager clipboard =
                        (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
                clipboard.setPrimaryClip(ClipData.newPlainText("password", e.password));
                Toast.makeText(MainActivity.this,
                        "Password copied for " + e.site, Toast.LENGTH_SHORT).show();
            }
        });

        siteInput = makeEdit("Site");
        userInput = makeEdit("Username");
        passInput = makeEdit("Password");
        passInput.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);

        LinearLayout.LayoutParams inputParams = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT);
        inputParams.topMargin = dp(6);
        root.addView(siteInput, inputParams);
        root.addView(userInput, inputParams);
        root.addView(passInput, inputParams);

        LinearLayout buttons = new LinearLayout(this);
        buttons.setOrientation(LinearLayout.HORIZONTAL);
        LinearLayout.LayoutParams rowParams = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT);
        rowParams.topMargin = dp(8);

        Button add = makeButton("Add");
        Button delete = makeButton("Delete selected");
        Button save = makeButton("Save");

        add.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                addEntry();
            }
        });
        delete.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                deleteEntry();
            }
        });
        save.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                if (saveVault())
                    status.setText("Saved " + entries.size() + " entries.");
                else
                    status.setText("Could not save the vault.");
            }
        });

        LinearLayout.LayoutParams buttonParams = new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        buttonParams.rightMargin = dp(6);
        buttons.addView(add, buttonParams);
        buttons.addView(delete, buttonParams);
        buttons.addView(save, buttonParams);
        root.addView(buttons, rowParams);

        setContentView(root);
    }

    private EditText makeEdit(String hint) {
        EditText edit = new EditText(this);
        edit.setHint(hint);
        edit.setSingleLine(true);
        return edit;
    }

    private Button makeButton(String text) {
        Button button = new Button(this);
        button.setText(text);
        return button;
    }

    private EditText makePasswordEdit(String hint) {
        EditText edit = new EditText(this);
        edit.setHint(hint);
        edit.setSingleLine(true);
        edit.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        return edit;
    }

    /* ---------- dialogs ---------- */

    private AlertDialog showCreateDialog() {
        status.setText("First run: create a master password.");

        final EditText first = makePasswordEdit("Master password");
        final EditText second = makePasswordEdit("Confirm password");

        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(dp(20), dp(8), dp(20), 0);
        box.addView(first);
        box.addView(second);

        final AlertDialog dialog = new AlertDialog.Builder(this)
                .setTitle("Create vault")
                .setView(box)
                .setCancelable(false)
                .setPositiveButton("Create", null)
                .create();

        dialog.setOnShowListener(new DialogInterface.OnShowListener() {
            @Override
            public void onShow(DialogInterface d) {
                dialog.getButton(AlertDialog.BUTTON_POSITIVE)
                        .setOnClickListener(new View.OnClickListener() {
                            @Override
                            public void onClick(View v) {
                                String a = first.getText().toString();
                                String b = second.getText().toString();

                                if (a.isEmpty()) {
                                    first.setError("Required");
                                    return;
                                }
                                if (!a.equals(b)) {
                                    second.setError("Passwords do not match");
                                    return;
                                }

                                try {
                                    salt = new byte[SALT_LEN];
                                    new SecureRandom().nextBytes(salt);
                                    key = deriveKey(a, salt);

                                    entries.clear();
                                    refreshList();

                                    if (!saveVault()) {
                                        status.setText("Could not save the vault.");
                                        return;
                                    }

                                    status.setText("Vault created. Add your first entry.");
                                    dialog.dismiss();
                                } catch (GeneralSecurityException ex) {
                                    Toast.makeText(MainActivity.this,
                                            "Crypto error: " + ex.getMessage(),
                                            Toast.LENGTH_LONG).show();
                                }
                            }
                        });
            }
        });

        dialog.show();
        return dialog;
    }

    private AlertDialog showUnlockDialog(String message) {
        final EditText password = makePasswordEdit("Master password");

        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(dp(20), dp(8), dp(20), 0);
        box.addView(password);

        final AlertDialog dialog = new AlertDialog.Builder(this)
                .setTitle("Unlock vault")
                .setMessage(message)
                .setView(box)
                .setCancelable(false)
                .setPositiveButton("Unlock", null)
                .create();

        dialog.setOnShowListener(new DialogInterface.OnShowListener() {
            @Override
            public void onShow(DialogInterface d) {
                dialog.getButton(AlertDialog.BUTTON_POSITIVE)
                        .setOnClickListener(new View.OnClickListener() {
                            @Override
                            public void onClick(View v) {
                                String passwordText = password.getText().toString();

                                if (passwordText.isEmpty()) {
                                    password.setError("Required");
                                    return;
                                }

                                try {
                                    loadVault(passwordText);
                                    refreshList();
                                    status.setText(entries.isEmpty()
                                            ? "Unlocked. No entries yet."
                                            : "Unlocked.");
                                    dialog.dismiss();
                                } catch (GeneralSecurityException ex) {
                                    dialog.setMessage("Wrong master password, try again.");
                                    password.selectAll();
                                } catch (IOException ex) {
                                    dialog.setMessage("Could not read vault: " + ex.getMessage());
                                }
                            }
                        });
            }
        });

        dialog.show();
        return dialog;
    }

    /* ---------- entries ---------- */

    private void addEntry() {
        String site = siteInput.getText().toString().trim();
        String username = userInput.getText().toString().trim();
        String password = passInput.getText().toString();

        if (site.isEmpty()) {
            siteInput.setError("Site is required");
            return;
        }

        Entry e = new Entry();
        e.site = site;
        e.username = username;
        e.password = password;
        entries.add(e);

        refreshList();
        selected = entries.size() - 1;

        siteInput.setText("");
        userInput.setText("");
        passInput.setText("");
        siteInput.requestFocus();

        status.setText("Entry added. Tap Save, or just leave the app.");
    }

    private void deleteEntry() {
        if (selected < 0 || selected >= entries.size()) {
            Toast.makeText(this, "Tap an entry in the list first.", Toast.LENGTH_SHORT).show();
            return;
        }

        entries.remove(selected);
        selected = -1;
        refreshList();
        status.setText("Entry deleted. Tap Save, or just leave the app.");
    }

    private void refreshList() {
        labels.clear();
        for (Entry e : entries)
            labels.add(e.site + "  —  " + e.username);
        adapter.notifyDataSetChanged();

        if (!entries.isEmpty())
            listView.setSelection(entries.size() - 1);
    }

    /* ---------- vault file ---------- */

    private byte[] deriveKey(String password, byte[] salt) throws GeneralSecurityException {
        PBEKeySpec spec = new PBEKeySpec(password.toCharArray(), salt,
                PBKDF2_ITERATIONS, 256);
        SecretKeyFactory factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
        return factory.generateSecret(spec).getEncoded();
    }

    private boolean saveVault() {
        if (key == null || salt == null)
            return false;

        FileOutputStream out = null;
        try {
            ByteArrayOutputStream buffer = new ByteArrayOutputStream();
            DataOutputStream data = new DataOutputStream(buffer);
            data.writeInt(entries.size());
            for (Entry e : entries) {
                data.writeUTF(e.site);
                data.writeUTF(e.username);
                data.writeUTF(e.password);
            }
            data.flush();

            byte[] iv = new byte[IV_LEN];
            new SecureRandom().nextBytes(iv);

            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"),
                    new GCMParameterSpec(128, iv));
            byte[] ciphertext = cipher.doFinal(buffer.toByteArray());

            out = new FileOutputStream(vaultFile);
            out.write(MAGIC.getBytes("US-ASCII"));
            out.write(salt);
            out.write(iv);
            out.write(ciphertext);
            return true;
        } catch (Exception ex) {
            return false;
        } finally {
            if (out != null) {
                try {
                    out.close();
                } catch (IOException ignored) {
                }
            }
        }
    }

    private void loadVault(String password)
            throws GeneralSecurityException, IOException {
        byte[] data = readAll(vaultFile);
        int headerLength = MAGIC.length() + SALT_LEN + IV_LEN;

        if (data.length <= headerLength
                || !MAGIC.equals(new String(data, 0, MAGIC.length(), "US-ASCII")))
            throw new IOException("not a vault file");

        byte[] fileSalt = Arrays.copyOfRange(data, MAGIC.length(),
                MAGIC.length() + SALT_LEN);
        byte[] iv = Arrays.copyOfRange(data, MAGIC.length() + SALT_LEN,
                headerLength);
        byte[] ciphertext = Arrays.copyOfRange(data, headerLength, data.length);

        byte[] fileKey = deriveKey(password, fileSalt);

        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(fileKey, "AES"),
                new GCMParameterSpec(128, iv));
        byte[] payload = cipher.doFinal(ciphertext);

        List<Entry> loaded = new ArrayList<Entry>();
        DataInputStream in = new DataInputStream(new ByteArrayInputStream(payload));
        int count = in.readInt();

        for (int i = 0; i < count; i++) {
            Entry e = new Entry();
            e.site = in.readUTF();
            e.username = in.readUTF();
            e.password = in.readUTF();
            loaded.add(e);
        }

        entries.clear();
        entries.addAll(loaded);
        salt = fileSalt;
        key = fileKey;
    }

    private byte[] readAll(File file) throws IOException {
        FileInputStream in = new FileInputStream(file);
        try {
            ByteArrayOutputStream buffer = new ByteArrayOutputStream();
            byte[] chunk = new byte[4096];
            int read;
            while ((read = in.read(chunk)) > 0)
                buffer.write(chunk, 0, read);
            return buffer.toByteArray();
        } finally {
            in.close();
        }
    }

    @Override
    protected void onPause() {
        super.onPause();
        if (key != null)
            saveVault();
    }
}
