package com.clacyworld.cwprotect;

import org.bukkit.BanList;
import org.bukkit.Bukkit;
import org.bukkit.ChatColor;
import org.bukkit.Location;
import org.bukkit.command.Command;
import org.bukkit.command.CommandExecutor;
import org.bukkit.command.CommandSender;
import org.bukkit.configuration.file.YamlConfiguration;
import org.bukkit.entity.Player;
import org.bukkit.entity.Projectile;
import org.bukkit.event.Cancellable;
import org.bukkit.event.Event;
import org.bukkit.event.EventHandler;
import org.bukkit.event.EventPriority;
import org.bukkit.event.Listener;
import org.bukkit.event.block.BlockBreakEvent;
import org.bukkit.event.block.BlockDamageEvent;
import org.bukkit.event.block.BlockPlaceEvent;
import org.bukkit.event.entity.EntityDamageByEntityEvent;
import org.bukkit.event.entity.EntityPickupItemEvent;
import org.bukkit.event.inventory.InventoryClickEvent;
import org.bukkit.event.inventory.InventoryDragEvent;
import org.bukkit.event.inventory.InventoryOpenEvent;
import org.bukkit.event.player.AsyncPlayerChatEvent;
import org.bukkit.event.player.PlayerArmorStandManipulateEvent;
import org.bukkit.event.player.PlayerCommandPreprocessEvent;
import org.bukkit.event.player.PlayerDropItemEvent;
import org.bukkit.event.player.PlayerEditBookEvent;
import org.bukkit.event.player.PlayerFishEvent;
import org.bukkit.event.player.PlayerInteractEntityEvent;
import org.bukkit.event.player.PlayerInteractEvent;
import org.bukkit.event.player.PlayerItemConsumeEvent;
import org.bukkit.event.player.PlayerItemHeldEvent;
import org.bukkit.event.player.PlayerJoinEvent;
import org.bukkit.event.player.PlayerMoveEvent;
import org.bukkit.event.player.PlayerQuitEvent;
import org.bukkit.event.player.PlayerSwapHandItemsEvent;
import org.bukkit.event.player.PlayerToggleFlightEvent;
import org.bukkit.event.player.PlayerVelocityEvent;
import org.bukkit.plugin.java.JavaPlugin;
import org.bukkit.scheduler.BukkitTask;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Date;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

public final class CWProtect extends JavaPlugin implements Listener, CommandExecutor {

    private static final String PROTECT_PERMISSION = "cwprotect.protect";
    private static final String TITLE_TEXT = "ВВЕДИТЕ ПАРОЛЬ";
    private static final String SUBTITLE_TEXT = ChatColor.YELLOW + "без него вы не сможете зайти!";

    private final Set<UUID> awaitingAuthentication = ConcurrentHashMap.newKeySet();
    private final Set<UUID> currentlyProtected = ConcurrentHashMap.newKeySet();
    private final Map<UUID, Integer> failedAttempts = new HashMap<>();
    private final List<String> acceptedPasswords = new ArrayList<>();

    private File attemptsFile;
    private BukkitTask titleTask;
    private BukkitTask protectionAuditTask;

    @Override
    public void onEnable() {
        saveDefaultConfig();
        loadPasswords();

        if (acceptedPasswords.isEmpty()) {
            getLogger().severe("No non-empty passwords configured. CWprotect will be disabled to avoid locking administrators out.");
            Bukkit.getPluginManager().disablePlugin(this);
            return;
        }

        loadAttempts();

        if (getCommand("cwpass") == null) {
            getLogger().severe("Command 'cwpass' is missing from plugin.yml.");
            Bukkit.getPluginManager().disablePlugin(this);
            return;
        }

        getCommand("cwpass").setExecutor(this);
        Bukkit.getPluginManager().registerEvents(this, this);
        registerPaperChatEventIfAvailable();

        long refreshTicks = Math.max(10L, getConfig().getLong("title-refresh-ticks", 40L));
        titleTask = Bukkit.getScheduler().runTaskTimer(this, this::refreshTitles, 0L, refreshTicks);

        // Permission plugins and console commands can grant OP/permissions while a player is online.
        // Poll the effective state so those changes also trigger authentication.
        auditProtectionStatus();
        protectionAuditTask = Bukkit.getScheduler().runTaskTimer(
                this,
                this::auditProtectionStatus,
                1L,
                20L
        );

        getLogger().info("CWprotect enabled. OP status and " + PROTECT_PERMISSION
                + " are checked on join and while players are online.");
    }

    @Override
    public void onDisable() {
        if (titleTask != null) {
            titleTask.cancel();
            titleTask = null;
        }
        if (protectionAuditTask != null) {
            protectionAuditTask.cancel();
            protectionAuditTask = null;
        }
        awaitingAuthentication.clear();
        currentlyProtected.clear();
    }

    private void loadPasswords() {
        acceptedPasswords.clear();
        for (String password : getConfig().getStringList("passwords")) {
            if (password != null && !password.isBlank()) {
                acceptedPasswords.add(password);
            }
        }
    }

    private void loadAttempts() {
        if (!getDataFolder().exists() && !getDataFolder().mkdirs()) {
            getLogger().severe("Could not create plugin data folder. Failed-attempt persistence may not work.");
        }

        attemptsFile = new File(getDataFolder(), "attempts.yml");
        if (!attemptsFile.exists()) {
            try {
                if (!attemptsFile.createNewFile()) {
                    getLogger().warning("Could not create attempts.yml.");
                }
            } catch (IOException exception) {
                getLogger().severe("Could not create attempts.yml: " + exception.getMessage());
            }
        }

        YamlConfiguration data = YamlConfiguration.loadConfiguration(attemptsFile);
        failedAttempts.clear();

        for (String key : data.getKeys(false)) {
            try {
                UUID uuid = UUID.fromString(key);
                int count = Math.max(0, data.getInt(key, 0));
                if (count > 0) {
                    failedAttempts.put(uuid, count);
                }
            } catch (IllegalArgumentException ignored) {
                getLogger().warning("Ignoring invalid UUID in attempts.yml: " + key);
            }
        }
    }

    private void saveAttempts() {
        if (attemptsFile == null) {
            return;
        }

        YamlConfiguration data = new YamlConfiguration();
        for (Map.Entry<UUID, Integer> entry : failedAttempts.entrySet()) {
            data.set(entry.getKey().toString(), entry.getValue());
        }

        File temporaryFile = new File(getDataFolder(), "attempts.yml.tmp");
        try {
            data.save(temporaryFile);
            try {
                Files.move(
                        temporaryFile.toPath(),
                        attemptsFile.toPath(),
                        StandardCopyOption.REPLACE_EXISTING,
                        StandardCopyOption.ATOMIC_MOVE
                );
            } catch (AtomicMoveNotSupportedException ignored) {
                Files.move(temporaryFile.toPath(), attemptsFile.toPath(), StandardCopyOption.REPLACE_EXISTING);
            }
        } catch (IOException exception) {
            getLogger().severe("Could not save failed login attempts: " + exception.getMessage());
        }
    }

    private boolean isLocked(Player player) {
        return player != null && awaitingAuthentication.contains(player.getUniqueId());
    }

    private boolean shouldProtect(Player player) {
        return player.isOp() || player.hasPermission(PROTECT_PERMISSION);
    }

    @EventHandler(priority = EventPriority.HIGHEST)
    public void onJoin(PlayerJoinEvent event) {
        Player player = event.getPlayer();
        UUID uuid = player.getUniqueId();
        if (!shouldProtect(player)) {
            currentlyProtected.remove(uuid);
            return;
        }

        currentlyProtected.add(uuid);
        requireAuthentication(player);
    }

    @EventHandler(priority = EventPriority.MONITOR)
    public void onQuit(PlayerQuitEvent event) {
        // Authentication is intentionally not persisted: every new connection requires a new password.
        UUID uuid = event.getPlayer().getUniqueId();
        awaitingAuthentication.remove(uuid);
        currentlyProtected.remove(uuid);
    }

    private void requireAuthentication(Player player) {
        UUID uuid = player.getUniqueId();
        if (awaitingAuthentication.add(uuid)) {
            player.sendTitle(gradient(TITLE_TEXT), SUBTITLE_TEXT, 5, 60, 10);
            player.sendMessage(ChatColor.RED + "Для доступа введите пароль: /cwpass <пароль>");
        }
    }

    private void auditProtectionStatus() {
        for (Player player : Bukkit.getOnlinePlayers()) {
            UUID uuid = player.getUniqueId();
            if (shouldProtect(player)) {
                if (currentlyProtected.add(uuid)) {
                    requireAuthentication(player);
                    getLogger().info("Newly protected player " + player.getName()
                            + " must authenticate after receiving OP or " + PROTECT_PERMISSION + ".");
                }
            } else {
                // Do not unlock an already challenged session if permissions are removed again.
                currentlyProtected.remove(uuid);
            }
        }
    }

    private void refreshTitles() {
        for (UUID uuid : Set.copyOf(awaitingAuthentication)) {
            Player player = Bukkit.getPlayer(uuid);
            if (player == null) {
                awaitingAuthentication.remove(uuid);
                continue;
            }
            player.sendTitle(gradient(TITLE_TEXT), SUBTITLE_TEXT, 0, 50, 5);
        }
    }

    @EventHandler(priority = EventPriority.HIGHEST, ignoreCancelled = true)
    public void onChat(AsyncPlayerChatEvent event) {
        if (isLocked(event.getPlayer())) {
            event.setCancelled(true);
        }
    }

    @EventHandler(priority = EventPriority.HIGHEST, ignoreCancelled = true)
    public void onCommand(PlayerCommandPreprocessEvent event) {
        if (!isLocked(event.getPlayer())) {
            return;
        }

        String message = event.getMessage();
        String commandLine = message.startsWith("/") ? message.substring(1) : message;
        String[] parts = commandLine.trim().split("\\s+", 2);
        String label = parts.length == 0 ? "" : parts[0].toLowerCase(Locale.ROOT);
        int namespaceSeparator = label.indexOf(':');
        if (namespaceSeparator >= 0) {
            label = label.substring(namespaceSeparator + 1);
        }

        if (!label.equals("cwpass")) {
            event.setCancelled(true);
            event.getPlayer().sendMessage(ChatColor.RED + "Сначала выполните /cwpass <пароль>.");
        }
    }

    @EventHandler(priority = EventPriority.HIGHEST, ignoreCancelled = true)
    public void onMove(PlayerMoveEvent event) {
        if (!isLocked(event.getPlayer()) || event.getTo() == null) {
            return;
        }

        Location from = event.getFrom();
        Location to = event.getTo();
        boolean positionChanged = from.getWorld() != to.getWorld()
                || from.getX() != to.getX()
                || from.getY() != to.getY()
                || from.getZ() != to.getZ();

        if (positionChanged) {
            Location fixed = from.clone();
            fixed.setYaw(to.getYaw());
            fixed.setPitch(to.getPitch());
            event.setTo(fixed);
        }
    }

    @EventHandler(priority = EventPriority.HIGHEST, ignoreCancelled = true)
    public void onVelocity(PlayerVelocityEvent event) {
        if (isLocked(event.getPlayer())) {
            event.setCancelled(true);
        }
    }

    @EventHandler(priority = EventPriority.HIGHEST, ignoreCancelled = true)
    public void onToggleFlight(PlayerToggleFlightEvent event) {
        if (isLocked(event.getPlayer())) {
            event.setCancelled(true);
        }
    }

    @EventHandler(priority = EventPriority.HIGHEST, ignoreCancelled = true)
    public void onBlockBreak(BlockBreakEvent event) {
        if (isLocked(event.getPlayer())) {
            event.setCancelled(true);
        }
    }

    @EventHandler(priority = EventPriority.HIGHEST, ignoreCancelled = true)
    public void onBlockPlace(BlockPlaceEvent event) {
        if (isLocked(event.getPlayer())) {
            event.setCancelled(true);
        }
    }

    @EventHandler(priority = EventPriority.HIGHEST, ignoreCancelled = true)
    public void onBlockDamage(BlockDamageEvent event) {
        if (isLocked(event.getPlayer())) {
            event.setCancelled(true);
        }
    }

    @EventHandler(priority = EventPriority.HIGHEST, ignoreCancelled = true)
    public void onInteract(PlayerInteractEvent event) {
        if (isLocked(event.getPlayer())) {
            event.setCancelled(true);
        }
    }

    @EventHandler(priority = EventPriority.HIGHEST, ignoreCancelled = true)
    public void onInteractEntity(PlayerInteractEntityEvent event) {
        if (isLocked(event.getPlayer())) {
            event.setCancelled(true);
        }
    }

    @EventHandler(priority = EventPriority.HIGHEST, ignoreCancelled = true)
    public void onArmorStandManipulate(PlayerArmorStandManipulateEvent event) {
        if (isLocked(event.getPlayer())) {
            event.setCancelled(true);
        }
    }

    @EventHandler(priority = EventPriority.HIGHEST, ignoreCancelled = true)
    public void onInventoryOpen(InventoryOpenEvent event) {
        if (event.getPlayer() instanceof Player player && isLocked(player)) {
            event.setCancelled(true);
        }
    }

    @EventHandler(priority = EventPriority.HIGHEST, ignoreCancelled = true)
    public void onInventoryClick(InventoryClickEvent event) {
        if (event.getWhoClicked() instanceof Player player && isLocked(player)) {
            event.setCancelled(true);
        }
    }

    @EventHandler(priority = EventPriority.HIGHEST, ignoreCancelled = true)
    public void onInventoryDrag(InventoryDragEvent event) {
        if (event.getWhoClicked() instanceof Player player && isLocked(player)) {
            event.setCancelled(true);
        }
    }

    @EventHandler(priority = EventPriority.HIGHEST, ignoreCancelled = true)
    public void onDrop(PlayerDropItemEvent event) {
        if (isLocked(event.getPlayer())) {
            event.setCancelled(true);
        }
    }

    @EventHandler(priority = EventPriority.HIGHEST, ignoreCancelled = true)
    public void onSwapHands(PlayerSwapHandItemsEvent event) {
        if (isLocked(event.getPlayer())) {
            event.setCancelled(true);
        }
    }

    @EventHandler(priority = EventPriority.HIGHEST, ignoreCancelled = true)
    public void onHeldItem(PlayerItemHeldEvent event) {
        if (isLocked(event.getPlayer())) {
            event.setCancelled(true);
        }
    }

    @EventHandler(priority = EventPriority.HIGHEST, ignoreCancelled = true)
    public void onConsume(PlayerItemConsumeEvent event) {
        if (isLocked(event.getPlayer())) {
            event.setCancelled(true);
        }
    }

    @EventHandler(priority = EventPriority.HIGHEST, ignoreCancelled = true)
    public void onFish(PlayerFishEvent event) {
        if (isLocked(event.getPlayer())) {
            event.setCancelled(true);
        }
    }

    @EventHandler(priority = EventPriority.HIGHEST, ignoreCancelled = true)
    public void onEditBook(PlayerEditBookEvent event) {
        if (isLocked(event.getPlayer())) {
            event.setCancelled(true);
        }
    }

    @EventHandler(priority = EventPriority.HIGHEST, ignoreCancelled = true)
    public void onPickup(EntityPickupItemEvent event) {
        if (event.getEntity() instanceof Player player && isLocked(player)) {
            event.setCancelled(true);
        }
    }

    @EventHandler(priority = EventPriority.HIGHEST, ignoreCancelled = true)
    public void onPlayerDamageEntity(EntityDamageByEntityEvent event) {
        if (event.getDamager() instanceof Player player && isLocked(player)) {
            event.setCancelled(true);
            return;
        }

        if (event.getDamager() instanceof Projectile projectile
                && projectile.getShooter() instanceof Player player
                && isLocked(player)) {
            event.setCancelled(true);
        }
    }

    private void registerPaperChatEventIfAvailable() {
        try {
            Class<?> rawEventClass = Class.forName("io.papermc.paper.event.player.AsyncChatEvent");
            if (!Event.class.isAssignableFrom(rawEventClass)) {
                return;
            }

            @SuppressWarnings("unchecked")
            Class<? extends Event> eventClass = (Class<? extends Event>) rawEventClass;

            Bukkit.getPluginManager().registerEvent(
                    eventClass,
                    this,
                    EventPriority.HIGHEST,
                    (listener, event) -> {
                        if (event instanceof org.bukkit.event.player.PlayerEvent playerEvent
                                && event instanceof Cancellable cancellable
                                && isLocked(playerEvent.getPlayer())) {
                            cancellable.setCancelled(true);
                        }
                    },
                    this,
                    true
            );
        } catch (ClassNotFoundException ignored) {
            // Spigot does not expose Paper's Adventure chat event. AsyncPlayerChatEvent is used there.
        } catch (LinkageError error) {
            getLogger().warning("Could not hook Paper's modern chat event: " + error.getMessage());
        }
    }

    @Override
    public boolean onCommand(CommandSender sender, Command command, String label, String[] args) {
        if (!(sender instanceof Player player)) {
            sender.sendMessage("This command can only be used by a player.");
            return true;
        }

        if (!isLocked(player)) {
            player.sendMessage(ChatColor.GREEN + "Вы уже авторизованы или авторизация не требуется.");
            return true;
        }

        if (args.length == 0) {
            player.sendMessage(ChatColor.YELLOW + "Использование: /cwpass <пароль>");
            return true;
        }

        String suppliedPassword = String.join(" ", args);
        if (isPasswordCorrect(suppliedPassword)) {
            UUID uuid = player.getUniqueId();
            awaitingAuthentication.remove(uuid);
            failedAttempts.remove(uuid);
            saveAttempts();

            player.sendTitle("", "", 0, 1, 0);
            player.sendMessage(ChatColor.GREEN + "Пароль принят. Доступ разрешён.");
            getLogger().info("Player " + player.getName() + " completed CWprotect authentication.");
            return true;
        }

        UUID uuid = player.getUniqueId();
        int attempts = failedAttempts.merge(uuid, 1, Integer::sum);
        saveAttempts();

        int attemptLimit = Math.max(1, getConfig().getInt("attempt-limit", 3));
        if (attempts >= attemptLimit) {
            applyTemporaryBan(player);
        } else {
            player.sendMessage(ChatColor.RED + "Неверный пароль. Попытка "
                    + attempts + " из " + attemptLimit + ".");
        }
        return true;
    }

    private boolean isPasswordCorrect(String suppliedPassword) {
        byte[] supplied = suppliedPassword.getBytes(StandardCharsets.UTF_8);
        boolean matched = false;

        for (String accepted : acceptedPasswords) {
            boolean currentMatch = MessageDigest.isEqual(
                    supplied,
                    accepted.getBytes(StandardCharsets.UTF_8)
            );
            matched |= currentMatch;
        }
        return matched;
    }

    private void applyTemporaryBan(Player player) {
        String commandTemplate = getConfig().getString(
                "ban-command",
                "tempban %player% 48h &cпопытка взлома"
        );
        String commandLine = commandTemplate == null ? "" : commandTemplate
                .replace("%player%", player.getName())
                .replace("%uuid%", player.getUniqueId().toString())
                .trim();

        boolean commandExecuted = false;
        if (!commandLine.isEmpty()) {
            commandExecuted = Bukkit.dispatchCommand(Bukkit.getConsoleSender(), commandLine);
        }

        if (!commandExecuted) {
            applyNativeFallbackBan(player);
            getLogger().warning("Configured tempban command was unavailable or returned false; applied Bukkit's native timed name ban instead.");
        }

        getLogger().warning("Player " + player.getName() + " reached the CWprotect failed-password limit.");
        player.kickPlayer(ChatColor.RED + "Слишком много неверных попыток. Блокировка на 48 часов.");
    }

    private void applyNativeFallbackBan(Player player) {
        int hours = Math.max(1, getConfig().getInt("ban-duration-hours", 48));
        String reason = ChatColor.translateAlternateColorCodes(
                '&',
                getConfig().getString("fallback-ban-reason", "&cпопытка взлома")
        );
        Date expiresAt = new Date(System.currentTimeMillis() + hours * 60L * 60L * 1000L);
        Bukkit.getBanList(BanList.Type.NAME).addBan(
                player.getName(),
                reason,
                expiresAt,
                "CWprotect"
        );
    }

    private String gradient(String text) {
        int[] codePoints = text.codePoints().toArray();
        StringBuilder result = new StringBuilder(text.length() * 14);

        int startRed = 255;
        int startGreen = 45;
        int startBlue = 45;
        int endRed = 135;
        int endGreen = 0;
        int endBlue = 0;

        for (int i = 0; i < codePoints.length; i++) {
            double ratio = codePoints.length <= 1 ? 0.0 : (double) i / (codePoints.length - 1);
            int red = (int) Math.round(startRed + (endRed - startRed) * ratio);
            int green = (int) Math.round(startGreen + (endGreen - startGreen) * ratio);
            int blue = (int) Math.round(startBlue + (endBlue - startBlue) * ratio);

            String hex = String.format("%06X", (red << 16) | (green << 8) | blue);
            result.append(ChatColor.COLOR_CHAR).append('x');
            for (char digit : hex.toCharArray()) {
                result.append(ChatColor.COLOR_CHAR).append(digit);
            }
            result.appendCodePoint(codePoints[i]);
        }

        return result.toString();
    }
}
