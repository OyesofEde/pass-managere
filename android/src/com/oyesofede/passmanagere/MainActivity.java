package com.oyesofede.passmanagere;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ActivityNotFoundException;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.DialogInterface;
import android.content.Intent;
import android.content.res.Configuration;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.net.Uri;
import android.os.Bundle;
import android.text.InputType;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.AdapterView;
import android.widget.BaseAdapter;
import android.widget.Button;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.ListView;
import android.widget.ScrollView;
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
import java.security.MessageDigest;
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

    private static final String MAGIC_V1 = "PVLT0001";
    private static final String MAGIC_V2 = "PVLT0002";
    private static final int SALT_LEN = 16;
    private static final int IV_LEN = 12;
    private static final int HASH_LEN = 32;
    private static final int PBKDF2_ITERATIONS = 120000;

    private static class Entry {
        String site;
        String username;
        String password;
    }

    private static class RowHolder {
        TextView site;
        TextView user;
    }

    private File vaultFile;
    private byte[] salt;
    private byte[] key;

    /* view password: asked before revealing a saved password */
    private byte[] viewSalt;
    private byte[] viewHash;
    private boolean viewSetupPending;

    private final List<Entry> entries = new ArrayList<Entry>();

    private EntryAdapter adapter;
    private ListView listView;

    private int colorBg;
    private int colorCard;
    private int colorField;
    private int colorText;
    private int colorMuted;
    private int colorAccent;
    private int colorError;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        boolean night = (getResources().getConfiguration().uiMode
                & Configuration.UI_MODE_NIGHT_MASK) == Configuration.UI_MODE_NIGHT_YES;

        if (night) {
            colorBg = 0xFF12161C;
            colorCard = 0xFF1B222B;
            colorField = 0xFF232C36;
            colorText = 0xFFECEFF3;
            colorMuted = 0xFF9AA4B2;
            colorAccent = 0xFF2AA5BF;
            colorError = 0xFFFF6B6B;
        } else {
            colorBg = 0xFFF4F5F7;
            colorCard = 0xFFFFFFFF;
            colorField = 0xFFF1F3F5;
            colorText = 0xFF14181F;
            colorMuted = 0xFF6B7280;
            colorAccent = 0xFF0E7490;
            colorError = 0xFFD64545;
        }

        getWindow().setStatusBarColor(colorBg);
        if (!night) {
            getWindow().getDecorView().setSystemUiVisibility(
                    View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR);
        }

        vaultFile = new File(getFilesDir(), "vault.dat");

        if (vaultFile.exists())
            showUnlockScreen(false);
        else
            showUnlockScreen(true);
    }

    /* ---------- small helpers ---------- */

    private int dp(int value) {
        return (int) (value * getResources().getDisplayMetrics().density + 0.5f);
    }

    private Typeface medium() {
        return Typeface.create("sans-serif-medium", Typeface.NORMAL);
    }

    private TextView label(String text, float sp, int color, boolean bold) {
        TextView view = new TextView(this);
        view.setText(text);
        view.setTextSize(sp);
        view.setTextColor(color);
        if (bold)
            view.setTypeface(medium());
        return view;
    }

    private GradientDrawable roundBackground(int fill, int radiusDp) {
        GradientDrawable drawable = new GradientDrawable();
        drawable.setShape(GradientDrawable.RECTANGLE);
        drawable.setColor(fill);
        drawable.setCornerRadius(dp(radiusDp));
        return drawable;
    }

    private EditText field(String hint, boolean password) {
        EditText edit = new EditText(this);
        edit.setHint(hint);
        edit.setSingleLine(true);
        edit.setTextSize(15);
        edit.setTextColor(colorText);
        edit.setHintTextColor(colorMuted);
        edit.setPadding(dp(14), dp(12), dp(14), dp(12));
        edit.setBackground(roundBackground(colorField, 12));
        edit.setInputType(password
                ? InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD
                : InputType.TYPE_CLASS_TEXT);
        return edit;
    }

    private Button actionButton(String text) {
        Button button = new Button(this);
        button.setText(text);
        button.setAllCaps(false);
        button.setTextSize(16);
        button.setTypeface(medium());
        button.setTextColor(0xFFFFFFFF);
        button.setBackground(roundBackground(colorAccent, 12));
        button.setMinHeight(dp(50));
        button.setMinimumHeight(dp(50));
        return button;
    }

    private LinearLayout.LayoutParams paramsTop(int topDp) {
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT);
        params.topMargin = dp(topDp);
        return params;
    }

    /* ---------- unlock / create screen ---------- */

    private void showUnlockScreen(final boolean create) {
        ScrollView scroll = new ScrollView(this);
        scroll.setFillViewport(true);
        scroll.setBackgroundColor(colorBg);

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setGravity(Gravity.CENTER);
        root.setPadding(dp(24), dp(24), dp(24), dp(24));

        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setBackground(roundBackground(colorCard, 20));
        card.setPadding(dp(24), dp(28), dp(24), dp(24));
        card.setElevation(dp(6));

        TextView icon = label("🔐", 34, colorText, false);
        icon.setGravity(Gravity.CENTER);
        card.addView(icon);

        TextView title = label("Pass Manager", 24, colorText, true);
        title.setGravity(Gravity.CENTER);
        card.addView(title, paramsTop(6));

        TextView subtitle = label(create
                ? "Create a master password"
                : "Enter your master password", 14, colorMuted, false);
        subtitle.setGravity(Gravity.CENTER);
        card.addView(subtitle, paramsTop(4));

        final EditText password = field("Master password", true);
        card.addView(password, paramsTop(24));

        final EditText confirm = create ? field("Confirm password", true) : null;
        if (confirm != null)
            card.addView(confirm, paramsTop(12));

        final EditText viewPassword = create ? field("View password", true) : null;
        if (viewPassword != null) {
            card.addView(viewPassword, paramsTop(12));
            TextView hint = label(
                    "Asked before showing a saved password. Advisable to make it different from your master password.",
                    12, colorMuted, false);
            card.addView(hint, paramsTop(6));
        }

        final TextView error = label("", 13, colorError, false);
        error.setVisibility(View.GONE);
        card.addView(error, paramsTop(10));

        Button action = actionButton(create ? "Create vault" : "Unlock");
        card.addView(action, paramsTop(14));

        action.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                String pass = password.getText().toString();

                if (pass.isEmpty()) {
                    error.setText("Enter a password first");
                    error.setVisibility(View.VISIBLE);
                    return;
                }

                if (create && !pass.equals(confirm.getText().toString())) {
                    error.setText("Passwords do not match");
                    error.setVisibility(View.VISIBLE);
                    return;
                }

                if (create) {
                    String viewPass = viewPassword.getText().toString();
                    if (viewPass.isEmpty()) {
                        error.setText("Set a view password too");
                        error.setVisibility(View.VISIBLE);
                        return;
                    }

                    try {
                        salt = new byte[SALT_LEN];
                        new SecureRandom().nextBytes(salt);
                        key = deriveKey(pass, salt);

                        viewSalt = new byte[SALT_LEN];
                        new SecureRandom().nextBytes(viewSalt);
                        viewHash = pbkdf2(viewPass, viewSalt, HASH_LEN * 8);

                        entries.clear();

                        if (!saveVault()) {
                            error.setText("Could not save the vault");
                            error.setVisibility(View.VISIBLE);
                            return;
                        }

                        showVaultScreen();
                    } catch (GeneralSecurityException ex) {
                        Toast.makeText(MainActivity.this,
                                "Crypto error: " + ex.getMessage(),
                                Toast.LENGTH_LONG).show();
                    }
                } else {
                    try {
                        loadVault(pass);
                        showVaultScreen();
                        if (viewSetupPending)
                            showViewSetupDialog();
                    } catch (GeneralSecurityException ex) {
                        error.setText("Wrong master password, try again");
                        error.setVisibility(View.VISIBLE);
                    } catch (IOException ex) {
                        error.setText("Could not read the vault file");
                        error.setVisibility(View.VISIBLE);
                    }
                }
            }
        });

        root.addView(card);
        scroll.addView(root);
        setContentView(scroll);
    }

    /* ---------- vault screen ---------- */

    private void showVaultScreen() {
        FrameLayout root = new FrameLayout(this);
        root.setBackgroundColor(colorBg);

        LinearLayout content = new LinearLayout(this);
        content.setOrientation(LinearLayout.VERTICAL);
        content.setPadding(dp(20), dp(20), dp(20), dp(10));

        content.addView(label("Passwords", 24, colorText, true));

        listView = new ListView(this);
        listView.setDivider(null);
        listView.setDividerHeight(dp(8));
        listView.setClipToPadding(false);
        listView.setPadding(0, dp(12), 0, dp(84));

        adapter = new EntryAdapter();
        listView.setAdapter(adapter);

        TextView empty = label("No entries yet.\nTap + to add one.", 15, colorMuted, false);
        empty.setGravity(Gravity.CENTER);

        FrameLayout listHolder = new FrameLayout(this);
        listHolder.addView(listView, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT));
        listHolder.addView(empty, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT));
        listView.setEmptyView(empty);

        content.addView(listHolder, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));

        listView.setOnItemClickListener(new AdapterView.OnItemClickListener() {
            @Override
            public void onItemClick(AdapterView<?> parent, View view, int position, long id) {
                showEntryDetail(position);
            }
        });

        listView.setOnItemLongClickListener(new AdapterView.OnItemLongClickListener() {
            @Override
            public boolean onItemLongClick(AdapterView<?> parent, View view,
                                           final int position, long id) {
                confirmDelete(position);
                return true;
            }
        });

        root.addView(content, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT));

        Button fab = new Button(this);
        fab.setText("+");
        fab.setAllCaps(false);
        fab.setTextSize(26);
        fab.setTextColor(0xFFFFFFFF);
        fab.setGravity(Gravity.CENTER);
        fab.setPadding(0, 0, 0, 0);
        fab.setMinHeight(0);
        fab.setMinimumHeight(0);
        fab.setMinWidth(0);
        fab.setMinimumWidth(0);

        GradientDrawable circle = new GradientDrawable();
        circle.setShape(GradientDrawable.OVAL);
        circle.setColor(colorAccent);
        fab.setBackground(circle);
        fab.setElevation(dp(8));

        FrameLayout.LayoutParams fabParams = new FrameLayout.LayoutParams(
                dp(58), dp(58), Gravity.BOTTOM | Gravity.END);
        fabParams.setMargins(0, 0, dp(22), dp(22));
        root.addView(fab, fabParams);

        fab.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                showAddDialog();
            }
        });

        setContentView(root);
    }

    private void refreshList() {
        if (adapter != null)
            adapter.notifyDataSetChanged();
    }

    /* ---------- entry detail / reveal / open ---------- */

    private void showEntryDetail(final int position) {
        final Entry entry = entries.get(position);

        new AlertDialog.Builder(this)
                .setTitle(entry.site)
                .setMessage(entry.username.isEmpty() ? "(no username)" : entry.username)
                .setNeutralButton("Open link", new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface dialog, int which) {
                        openLink(entry.site);
                    }
                })
                .setNegativeButton("Close", null)
                .setPositiveButton("Show password", new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface dialog, int which) {
                        promptViewPassword(position);
                    }
                })
                .show();
    }

    private void openLink(String site) {
        String url = site.trim().replace(" ", "%20");
        if (!url.matches("(?i)^[a-z][a-z0-9+.-]*://.*"))
            url = "https://" + url;

        try {
            startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(url)));
        } catch (ActivityNotFoundException ex) {
            Toast.makeText(this, "No app can open this link", Toast.LENGTH_SHORT).show();
        }
    }

    private void promptViewPassword(final int position) {
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(dp(20), dp(8), dp(20), 0);

        final EditText input = field("View password", true);
        box.addView(input);
        box.addView(label("Different from your master password is advisable.",
                12, colorMuted, false), paramsTop(6));

        final AlertDialog dialog = new AlertDialog.Builder(this)
                .setTitle("View password")
                .setView(box)
                .setNegativeButton("Cancel", null)
                .setPositiveButton("Show", null)
                .create();

        dialog.setOnShowListener(new DialogInterface.OnShowListener() {
            @Override
            public void onShow(DialogInterface d) {
                dialog.getButton(AlertDialog.BUTTON_POSITIVE)
                        .setOnClickListener(new View.OnClickListener() {
                            @Override
                            public void onClick(View v) {
                                String typed = input.getText().toString();

                                if (typed.isEmpty()) {
                                    input.setError("Required");
                                    return;
                                }
                                if (!verifyViewPassword(typed)) {
                                    input.setError("Wrong view password");
                                    input.selectAll();
                                    return;
                                }

                                dialog.dismiss();
                                showPassword(entries.get(position));
                            }
                        });
            }
        });

        dialog.show();
        input.requestFocus();
    }

    private void showPassword(final Entry entry) {
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(dp(20), dp(16), dp(20), dp(4));

        TextView passwordText = label(entry.password, 18, colorText, false);
        passwordText.setTypeface(Typeface.MONOSPACE);
        passwordText.setTextIsSelectable(true);
        box.addView(passwordText);

        new AlertDialog.Builder(this)
                .setTitle(entry.site)
                .setView(box)
                .setNegativeButton("Close", null)
                .setPositiveButton("Copy", new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface dialog, int which) {
                        ClipboardManager clipboard =
                                (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
                        clipboard.setPrimaryClip(ClipData.newPlainText("password", entry.password));
                        Toast.makeText(MainActivity.this,
                                "Password copied for " + entry.site, Toast.LENGTH_SHORT).show();
                    }
                })
                .show();
    }

    private void showViewSetupDialog() {
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(dp(20), dp(8), dp(20), 0);

        box.addView(label(
                "Choose a view password. It is asked before showing a saved password. "
                        + "Advisable to make it different from your master password.",
                13, colorMuted, false));
        box.addView(label("", 6, colorMuted, false));

        final EditText input = field("View password", true);
        box.addView(input);

        final AlertDialog dialog = new AlertDialog.Builder(this)
                .setTitle("Protect viewing")
                .setView(box)
                .setCancelable(false)
                .setPositiveButton("Save", null)
                .create();

        dialog.setOnShowListener(new DialogInterface.OnShowListener() {
            @Override
            public void onShow(DialogInterface d) {
                dialog.getButton(AlertDialog.BUTTON_POSITIVE)
                        .setOnClickListener(new View.OnClickListener() {
                            @Override
                            public void onClick(View v) {
                                String typed = input.getText().toString();

                                if (typed.isEmpty()) {
                                    input.setError("Required");
                                    return;
                                }

                                try {
                                    viewSalt = new byte[SALT_LEN];
                                    new SecureRandom().nextBytes(viewSalt);
                                    viewHash = pbkdf2(typed, viewSalt, HASH_LEN * 8);
                                    viewSetupPending = false;
                                    saveVault();
                                    dialog.dismiss();
                                    Toast.makeText(MainActivity.this,
                                            "View password saved", Toast.LENGTH_SHORT).show();
                                } catch (GeneralSecurityException ex) {
                                    input.setError("Crypto error");
                                }
                            }
                        });
            }
        });

        dialog.show();
    }

    private void confirmDelete(final int position) {
        final Entry entry = entries.get(position);

        new AlertDialog.Builder(this)
                .setTitle("Delete entry?")
                .setMessage(entry.site)
                .setNegativeButton("Cancel", null)
                .setPositiveButton("Delete", new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface dialog, int which) {
                        entries.remove(position);
                        saveVault();
                        refreshList();
                        Toast.makeText(MainActivity.this,
                                "Deleted " + entry.site, Toast.LENGTH_SHORT).show();
                    }
                })
                .show();
    }

    private void showAddDialog() {
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(dp(20), dp(8), dp(20), 0);

        final EditText site = field("Site or link", false);
        final EditText user = field("Username", false);
        final EditText pass = field("Password", true);

        box.addView(site);
        box.addView(user, paramsTop(10));
        box.addView(pass, paramsTop(10));

        final AlertDialog dialog = new AlertDialog.Builder(this)
                .setTitle("New entry")
                .setView(box)
                .setNegativeButton("Cancel", null)
                .setPositiveButton("Save", null)
                .create();

        dialog.setOnShowListener(new DialogInterface.OnShowListener() {
            @Override
            public void onShow(DialogInterface d) {
                dialog.getButton(AlertDialog.BUTTON_POSITIVE)
                        .setOnClickListener(new View.OnClickListener() {
                            @Override
                            public void onClick(View v) {
                                String siteText = site.getText().toString().trim();

                                if (siteText.isEmpty()) {
                                    site.setError("Required");
                                    return;
                                }

                                Entry entry = new Entry();
                                entry.site = siteText;
                                entry.username = user.getText().toString().trim();
                                entry.password = pass.getText().toString();

                                entries.add(entry);
                                saveVault();
                                refreshList();
                                listView.setSelection(entries.size() - 1);

                                dialog.dismiss();
                            }
                        });
            }
        });

        dialog.show();
        site.requestFocus();
    }

    /* ---------- list adapter ---------- */

    private class EntryAdapter extends BaseAdapter {
        @Override
        public int getCount() {
            return entries.size();
        }

        @Override
        public Object getItem(int position) {
            return entries.get(position);
        }

        @Override
        public long getItemId(int position) {
            return position;
        }

        @Override
        public View getView(int position, View convertView, ViewGroup parent) {
            LinearLayout row;
            RowHolder holder;

            if (convertView == null) {
                row = new LinearLayout(MainActivity.this);
                row.setOrientation(LinearLayout.VERTICAL);
                row.setPadding(dp(16), dp(14), dp(16), dp(14));
                row.setBackground(roundBackground(colorCard, 14));
                row.setElevation(dp(1));

                holder = new RowHolder();
                holder.site = label("", 16, colorText, true);
                holder.user = label("", 13, colorMuted, false);

                row.addView(holder.site);
                row.addView(holder.user, paramsTop(3));
                row.setTag(holder);
            } else {
                row = (LinearLayout) convertView;
                holder = (RowHolder) row.getTag();
            }

            Entry entry = entries.get(position);
            holder.site.setText(entry.site);
            holder.user.setText(entry.username.isEmpty() ? "no username" : entry.username);
            return row;
        }
    }

    /* ---------- crypto ---------- */

    private byte[] pbkdf2(String password, byte[] salt, int bits)
            throws GeneralSecurityException {
        PBEKeySpec spec = new PBEKeySpec(password.toCharArray(), salt,
                PBKDF2_ITERATIONS, bits);
        SecretKeyFactory factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
        return factory.generateSecret(spec).getEncoded();
    }

    private byte[] deriveKey(String password, byte[] salt)
            throws GeneralSecurityException {
        return pbkdf2(password, salt, 256);
    }

    private boolean verifyViewPassword(String password) {
        if (viewSalt == null || viewHash == null)
            return true;

        try {
            return MessageDigest.isEqual(viewHash, pbkdf2(password, viewSalt, HASH_LEN * 8));
        } catch (GeneralSecurityException ex) {
            return false;
        }
    }

    /* ---------- vault file ---------- */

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

            boolean withView = viewSalt != null && viewHash != null;
            if (withView) {
                data.write(viewSalt);
                data.write(viewHash);
            }
            data.flush();

            byte[] iv = new byte[IV_LEN];
            new SecureRandom().nextBytes(iv);

            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"),
                    new GCMParameterSpec(128, iv));
            byte[] ciphertext = cipher.doFinal(buffer.toByteArray());

            out = new FileOutputStream(vaultFile);
            out.write((withView ? MAGIC_V2 : MAGIC_V1).getBytes("US-ASCII"));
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
        int headerLength = MAGIC_V2.length() + SALT_LEN + IV_LEN;

        String magic = new String(data, 0, MAGIC_V2.length(), "US-ASCII");
        boolean isV2 = MAGIC_V2.equals(magic);
        boolean isV1 = MAGIC_V1.equals(magic);

        if (!isV1 && !isV2 || data.length <= headerLength)
            throw new IOException("not a vault file");

        byte[] fileSalt = Arrays.copyOfRange(data, MAGIC_V2.length(),
                MAGIC_V2.length() + SALT_LEN);
        byte[] iv = Arrays.copyOfRange(data, MAGIC_V2.length() + SALT_LEN,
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
            Entry entry = new Entry();
            entry.site = in.readUTF();
            entry.username = in.readUTF();
            entry.password = in.readUTF();
            loaded.add(entry);
        }

        // v1 vaults carry no view-password fields; ask for one after unlocking
        if (isV2) {
            byte[] fileViewSalt = new byte[SALT_LEN];
            byte[] fileViewHash = new byte[HASH_LEN];
            in.readFully(fileViewSalt);
            in.readFully(fileViewHash);
            viewSalt = fileViewSalt;
            viewHash = fileViewHash;
            viewSetupPending = false;
        } else {
            viewSalt = null;
            viewHash = null;
            viewSetupPending = true;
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
