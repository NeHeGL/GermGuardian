using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using GermGuardianTray.Ble;
using GermGuardianTray.Protocol;
using Windows.Devices.Enumeration;

namespace GermGuardianTray;

/// <summary>
/// Everything about ONE physical purifier's live BLE connection + auth/CRAM session +
/// command send/recover + keepalive polling. Extracted verbatim from MainForm (which used
/// to model exactly one connection for the app's lifetime) so the app can hold several of
/// these and switch which one is active. Owns its own <see cref="GattDeviceConnection"/>
/// and keepalive timer; reports everything the UI needs via events instead of touching
/// WinForms controls directly. The reverse-engineered protocol logic (timing constants,
/// magic bytes, counter handling) is unchanged from the single-device version.
/// </summary>
public sealed class GuardianDeviceSession : IDisposable
{
    public string Jm1Id { get; }

    private readonly GattDeviceConnection _connection = new();
    private readonly Dictionary<Guid, GattCharacteristicInfo> _characteristicsByUuid = [];

    // ---- Marshaling: reproduce the Control.InvokeRequired/BeginInvoke pattern the single-
    // device version relied on, so the two threadpool-originated handlers
    // (OnConnectionStatusChanged / OnCharacteristicValueChanged) still run their bodies on
    // the UI thread and serialize with the UI-thread-driven send path exactly as before. ----
    private readonly SynchronizationContext? _sync;
    private readonly int _uiThreadId;
    private bool InvokeRequired => Environment.CurrentManagedThreadId != _uiThreadId;
    private void BeginInvoke(Action a)
    {
        if (_sync is not null) _sync.Post(_ => a(), null);
        else a();
    }

    public GuardianDeviceSession(string jm1Id)
    {
        Jm1Id = jm1Id;
        _sync = SynchronizationContext.Current;
        _uiThreadId = Environment.CurrentManagedThreadId;

        _connection.ValueChanged += OnCharacteristicValueChanged;
        _connection.ConnectionStatusChanged += OnConnectionStatusChanged;
        _connection.DiagnosticMessage += msg => Log(msg);
        _keepAliveTimer.Tick += OnKeepAliveTick;
    }

    // ---- Events replacing the direct AppendLog / _dashboard.* / UpdateControlButtonsEnabled
    // calls the single-device version made inline. MainForm subscribes each into its existing
    // UI-update method bodies (with its usual InvokeRequired/BeginInvoke marshaling). ----

    public event Action<string>? LogMessage;
    public event Action<GuardianProtocol.Status, string?>? StatusChanged;
    public event Action<string>? NoteChanged;
    public event Action<string, string>? BannerChanged;
    public event Action<bool>? BusyChanged;
    public event Action<bool>? ControlsEnabledChanged;
    public event Action? DashboardEmptyRequested;
    public event Action? ControlAvailabilityChanged;
    public event Action<string>? ConnectionStatusTextChanged;
    public event Action<string>? LocalKeyLoaded;
    /// <summary>Fired the first time this session resolves a masterUUID it's confident is
    /// actually correct (the device-unique GATT service, not the generic template one - see
    /// <see cref="ResolveMasterUuid"/>). Host should persist it so future connections don't
    /// depend on live service discovery finding the right one again.</summary>
    public event Action<string>? MasterUuidResolved;
    public event Action? RescanRequested;
    public event Action<List<GattServiceInfo>>? ServicesDiscovered;
    /// <summary>Legacy auto-trial scaffolding: "this device's candidates are exhausted, pick a
    /// different detected unit". Catalog-scoped, so MainForm owns the actual choice.</summary>
    public event Func<Task>? SwitchToUntriedDeviceRequested;

    private void Log(string s) => LogMessage?.Invoke(s);
    private Task RaiseSwitchToUntriedDeviceAsync() => SwitchToUntriedDeviceRequested?.Invoke() ?? Task.CompletedTask;

    // ---- Read-only state MainForm's UI-update code reads directly off these fields today. ----
    public bool IsConnected => _connection.IsConnected;
    public GuardianProtocol.Status? LastStatus => _lastStatus;
    public bool PrimingSucceeded => _primingSucceeded;
    public bool PairingConfirmed => _pairingConfirmed;
    public byte[]? LocalKey => _localKey;
    public ulong? ConnectedAddress => _connectedAddress;
    public bool RecoverInProgress => _recoverInProgress;

    /// <summary>Always true for real operation - was a togglable Control-tab checkbox, since
    /// removed (see MainForm.WireSession/SwitchActiveDeviceAsync).</summary>
    public bool AutoPairEnabled { get; set; } = true;
    /// <summary>Always true for real operation - was a togglable Diagnostics-tab checkbox, since
    /// removed.</summary>
    public bool DecodeAspeEnabled { get; set; } = true;

    /// <summary>Background Get Status interval in seconds (phone default ~5–10). Clamped 2–30.</summary>
    public int StatusPollIntervalSeconds { get; set; } = 5;
    /// <summary>Shared "a foreground dashboard command is in flight" gate. RunDashboardCommand on
    /// MainForm sets it around a click; the session sets/reads it during transport-stall recover
    /// and the background poll. Lives here because the background poll (this class) must see it.</summary>
    public bool DashboardCommandBusy { get; set; }

    public bool TryGetCharacteristic(Guid uuid, out GattCharacteristicInfo info) =>
        _characteristicsByUuid.TryGetValue(uuid, out info!);

    public GattCharacteristicInfo? PairingCharacteristic =>
        _pairingCharacteristicUuid is { } uuid && _characteristicsByUuid.TryGetValue(uuid, out var info) ? info : null;

    public GattCharacteristicInfo? DataCharacteristic =>
        _dataCharacteristicUuid is { } uuid && _characteristicsByUuid.TryGetValue(uuid, out var info) ? info : null;

    public Guid? PairingCharacteristicUuid => _pairingCharacteristicUuid;
    public Guid? DataCharacteristicUuid => _dataCharacteristicUuid;

    public void SetPairingCharacteristicUuid(Guid uuid) => _pairingCharacteristicUuid = uuid;
    public void SetDataCharacteristicUuid(Guid uuid) => _dataCharacteristicUuid = uuid;

    public void SetLocalKey(byte[]? key) => _localKey = key;

    /// <summary>Injects a previously-persisted, already-proven-correct masterUUID so this
    /// session never needs to depend on live GATT service discovery for it at all - see
    /// <see cref="ResolveMasterUuid"/>.</summary>
    public void SetKnownMasterUuid(string? masterUuid) => _knownMasterUuid = masterUuid;

    /// <summary>Skip-pairing helper mirroring the old Control-tab button: assume the current
    /// local key already lives on the device.</summary>
    public void ConfirmPairingManually() => _pairingConfirmed = true;

    // ---- Diagnostics-tab GATT pass-throughs (the tree/read/write/subscribe buttons stay on
    // MainForm; the connection they act on lives here now). ----
    public Task SubscribeAsync(GattCharacteristicInfo info) => _connection.SubscribeAsync(info);
    public Task<byte[]> ReadAsync(GattCharacteristicInfo info) => _connection.ReadAsync(info);
    public Task WriteAsync(GattCharacteristicInfo info, byte[] data) => _connection.WriteAsync(info, data);

    public void Dispose()
    {
        try { _keepAliveTimer.Stop(); } catch { /* ignore */ }
        try { _keepAliveTimer.Dispose(); } catch { /* ignore */ }
        try { _primingCts?.Cancel(); _primingCts?.Dispose(); } catch { /* ignore */ }
        try { _connection.Dispose(); } catch { /* ignore */ }
        try { _sendLock.Dispose(); } catch { /* ignore */ }
    }

    // ---- Public lifecycle entry points ----

    /// <summary>Start the connection + auth for this device.</summary>
    public Task ConnectAsync(ulong address) => ConnectToAddressAsync(address, resetAuthBackoff: true);

    /// <summary>
    /// Disconnect cleanly WITHOUT reconnecting — the "switching away from this device" path.
    /// Derived from the teardown half of <see cref="PurgeAndRecoverAsync"/>, stopping before
    /// the "wait 5s then reconnect" part.
    /// </summary>
    public async Task TeardownAsync(string reason)
    {
        Log($"TEARDOWN: {reason}");
        Log("TEARDOWN: purging link + RX chunks + waiters (no reconnect).");

        try { _primingCts?.Cancel(); } catch { /* ignore */ }
        _responseWaiter?.TrySetResult(CommandResult.Timeout);
        _responseWaiter = null;
        _ackWaiter?.TrySetResult(false);
        _ackWaiter = null;
        _responseChunks.Clear();
        _primingSucceeded = false;
        _gattReady = false;
        _pairingConfirmed = false;
        _chunkSequence = 1;
        _consecutiveCommandFailures = 0;
        _consecutiveStatusFailures = 0;
        _pauseStatusPoll = false;
        _authFailStreak = 0;
        _nextAuthAttempt = DateTimeOffset.MinValue;
        _scheduledReconnectPending = false;
        _keepAliveTimer.Stop();

        // Best-effort: ACK any pending device TX before we tear the link down.
        if (_connection.IsConnected &&
            _characteristicsByUuid.TryGetValue(Uuid_00000011, out var ackChar))
        {
            try
            {
                for (var i = 0; i < 3; i++)
                {
                    await _connection.TryWriteAsync(ackChar, [0x00], forceWriteWithoutResponse: true);
                    await Task.Delay(40);
                }
                Log("TEARDOWN: flushed 00000011 ACKs.");
            }
            catch (Exception ex)
            {
                Log($"TEARDOWN: ACK flush skipped ({FormatException(ex)})");
            }
        }

        // Software session flush — phone stopCommunication is f010=00 only, then disconnect.
        await TryFlushDeviceSessionAsync();

        try { _connection.SetMaintainConnection(false); } catch { /* ignore */ }
        _characteristicsByUuid.Clear();
        try { _connection.Dispose(); } catch { /* ignore */ }
    }

    // ==================================================================================
    // Everything below is moved verbatim from MainForm.cs (single-device version), with
    // only these mechanical changes: AppendLog -> Log, _dashboard.* -> events,
    // UpdateControlButtonsEnabled() -> ControlAvailabilityChanged?.Invoke(),
    // _connectionStatusLabel.Text -> ConnectionStatusTextChanged, StartScanning() ->
    // RescanRequested, the _counterInput NumericUpDown -> a plain uint _counter,
    // CurrentDeviceJm1Id -> Jm1Id, and _keyBox -> LocalKeyLoaded.
    // ==================================================================================

    // Control (experimental) session key.
    private byte[]? _localKey;

    /// <summary>
    /// Testing showed writing Get Status/Set Speed to the same characteristic that accepted
    /// the pairing key write got rejected outright with ATT "Write Not Permitted" - evidence
    /// that pairing (key exchange) and regular data commands are two genuinely different
    /// characteristics, not one shared one as originally assumed. These are pinned separately
    /// instead of reusing a single SelectedCharacteristic for both.
    /// </summary>
    private Guid? _pairingCharacteristicUuid;
    private Guid? _dataCharacteristicUuid;

    /// <summary>
    /// Protocol counter smuggled through the old Control-tab NumericUpDown; now a plain field.
    /// The device tracks a persistent, strictly-increasing 32-bit counter; SendCommandAsync
    /// increments it by 1 per delivered command (never on a timeout — see below).
    /// </summary>
    private uint _counter;

    private static bool IsConnectionInterruption(Exception ex) =>
        ex is OperationCanceledException ||
        (ex is InvalidOperationException && ex.Message.Contains("unavailable", StringComparison.OrdinalIgnoreCase));

    public async Task<bool> PairAsync()
    {
        var info = PairingCharacteristic;
        if (info is null || _localKey is null) return false;
        try
        {
            var chunks = DataCarousel.BuildChunks(_localKey, 16);
            Log($"Pairing: writing {chunks.Count} chunk(s) to {info.Uuid}...");
            foreach (var chunk in chunks)
            {
                await _connection.WriteAsync(info, chunk);
                Log($"  chunk: {ToHex(chunk)}");
            }
            _counter = 0;
            Log("Pairing write complete. Try Get Status next to see if the device accepts this key.");
            return true;
        }
        catch (Exception ex)
        {
            Log($"Pairing failed: {FormatException(ex)}");
            _lastWriteWasInterrupted = IsConnectionInterruption(ex);
            return false;
        }
    }

    /// <summary>Writes just the raw 16-byte key with no data-carousel header, in case the
    /// selected characteristic expects a fixed-length value rather than the chunked format.</summary>
    public async Task<bool> PairRawAsync()
    {
        var info = PairingCharacteristic;
        if (info is null || _localKey is null) return false;
        try
        {
            Log($"Pairing (raw, no header): writing {_localKey.Length} bytes to {info.Uuid}: {ToHex(_localKey)}");
            await _connection.WriteAsync(info, _localKey);
            _counter = 0;
            Log("Raw key write complete. Try Get Status next to see if the device accepts this key.");
            return true;
        }
        catch (Exception ex)
        {
            Log($"Raw key write failed: {FormatException(ex)}");
            _lastWriteWasInterrupted = IsConnectionInterruption(ex);
            return false;
        }
    }

    /// <summary>
    /// Establishes a working localKey for a device currently in registration mode (Link held) -
    /// mirrors the vendor's own <c>Guardian.Device.prototype._registerDevice</c> exactly:
    /// try to recover whatever key the device already has first, and only mint a brand-new
    /// one if it turns out to have none. This merges what used
    /// to be two separate methods (a proven recover-only path, and a pair-new path that guessed
    /// BLE characteristics and was confirmed broken by design - see the pairing plan doc's
    /// "MAJOR CORRECTION") into the single flow the real app actually uses; it never asks the
    /// user which situation they're in, and neither should this.
    ///
    /// Shared setup (connect, cloud CRAM, getRegistryModeData → f010 carousel, f012 keyId
    /// selector) and the recover branch (read + decrypt f011) are proven end-to-end on real
    /// hardware. The generate-new branch (<see cref="IotsCramClient.GenerateLocalKeyAsync"/> +
    /// carousel-write to f011) is UNVERIFIED beyond the cloud call itself - every real capture
    /// this project has is of an already-keyed unit's recovery, never a genuine first-time
    /// pairing, so the exact BLE write target/format for delivering a newly-minted key has never
    /// been confirmed on the wire. f011 mirrors the recover branch's proven
    /// f012=selector/f011=key-material roles (write instead of read) rather than the
    /// disassembly-only f012 guess from before the fresh-pair capture superseded that reading
    /// for recovery - the more consistent inference, but still an inference. See
    /// [[pairing-feature-plan]] for the full history.
    /// </summary>
    /// <param name="allowGenerateNew">
    /// SAFETY GATE: only pass true when the caller has already confirmed this JM1 ID has no
    /// known key anywhere (not hardcoded, not persisted) - i.e. it's genuinely new to this app.
    /// When false, this method only ever reads/decrypts and can never write a key to the device,
    /// so it's safe to run against an already-working device (this is how recovery was safely
    /// proven against the one real physical unit this project has). When true and no existing
    /// key is found, the generate-new/write branch runs - restrict this to devices this app has
    /// never seen a key for, so it can never overwrite a real, working key.
    /// </param>
    public async Task<(byte[] Key, bool WasNewlyGenerated)?> EstablishLocalKeyAsync(
        ulong address, bool allowGenerateNew, CancellationToken ct = default)
    {
        Log($"KEY-ESTABLISH: starting (allowGenerateNew={allowGenerateNew}). Hold Link.");

        _suppressAutoAuth = true;
        try
        {
            return await EstablishLocalKeyCoreAsync(address, allowGenerateNew, ct);
        }
        finally
        {
            _suppressAutoAuth = false;
        }
    }

    private async Task<(byte[] Key, bool WasNewlyGenerated)?> EstablishLocalKeyCoreAsync(
        ulong address, bool allowGenerateNew, CancellationToken ct)
    {
        if (!IsConnected || _connectedAddress != address)
        {
            await ConnectToAddressAsync(address, resetAuthBackoff: true, runPrimingAndAuto: false);
        }
        for (var i = 0; i < 20 && !_gattReady && !ct.IsCancellationRequested; i++)
        {
            await Task.Delay(300, ct);
        }
        if (!_gattReady)
        {
            Log("KEY-ESTABLISH: GATT service discovery never completed - aborting.");
            return null;
        }

        if (!_characteristicsByUuid.TryGetValue(Uuid_F000, out var f000) ||
            !_characteristicsByUuid.TryGetValue(Uuid_F004, out var f004) ||
            !_characteristicsByUuid.TryGetValue(Uuid_F005, out var f005) ||
            !_characteristicsByUuid.TryGetValue(Uuid_F010, out var f010) ||
            !_characteristicsByUuid.TryGetValue(Uuid_F011, out var f011) ||
            !_characteristicsByUuid.TryGetValue(Uuid_F012, out var f012))
        {
            Log("KEY-ESTABLISH: missing f000/f004/f005/f010/f011/f012 - aborting.");
            return null;
        }

        var masterUuid = ResolveMasterUuid();
        if (masterUuid is null)
        {
            Log("KEY-ESTABLISH: could not resolve IoTS masterUUID from JM1 service UUID - aborting.");
            return null;
        }

        var cramOk = await TryCloudCramOnlyAsync(f000, f004, f005, ct);
        if (!cramOk)
        {
            Log("KEY-ESTABLISH: cloud CRAM failed — settling 3s, reconnecting once, retrying...");
            await TeardownAsync("KEY-ESTABLISH CRAM retry");
            await Task.Delay(3000, ct);
            await ConnectToAddressAsync(address, resetAuthBackoff: true, runPrimingAndAuto: false);
            for (var i = 0; i < 20 && !_gattReady && !ct.IsCancellationRequested; i++)
                await Task.Delay(300, ct);
            if (!_gattReady ||
                !_characteristicsByUuid.TryGetValue(Uuid_F000, out f000) ||
                !_characteristicsByUuid.TryGetValue(Uuid_F004, out f004) ||
                !_characteristicsByUuid.TryGetValue(Uuid_F005, out f005) ||
                !_characteristicsByUuid.TryGetValue(Uuid_F010, out f010) ||
                !_characteristicsByUuid.TryGetValue(Uuid_F011, out f011) ||
                !_characteristicsByUuid.TryGetValue(Uuid_F012, out f012))
            {
                Log("KEY-ESTABLISH: reconnect after CRAM failure did not restore GATT — aborting.");
                return null;
            }
            cramOk = await TryCloudCramOnlyAsync(f000, f004, f005, ct);
            if (!cramOk)
            {
                Log("KEY-ESTABLISH: cloud CRAM failed twice — aborting.");
                return null;
            }
        }

        if (_characteristicsByUuid.TryGetValue(Uuid_FFFF, out var ffff))
        {
            try
            {
                await _connection.SubscribeAsync(ffff);
                Log("KEY-ESTABLISH: CCCD ffff subscribed.");
            }
            catch (Exception ex)
            {
                Log($"KEY-ESTABLISH: CCCD ffff failed ({FormatException(ex)}) - continuing");
            }
        }

        const string central = "i:PC";
        const int keyId = 1;
        try
        {
            Log($"KEY-ESTABLISH: IoTS getRegistryModeData masterUUID={masterUuid} central={central}...");
            var registryModeData = await _iotsCram.GetRegistryModeDataAsync(masterUuid, central, ct);
            Log($"KEY-ESTABLISH: got {registryModeData.Length} registry-mode byte(s): {ToHex(registryModeData)}");
            if (registryModeData.Length == 0)
            {
                Log("KEY-ESTABLISH: empty registry body — aborting.");
                return null;
            }

            var registryChunks = DataCarousel.BuildChunks(registryModeData, 16);
            Log($"KEY-ESTABLISH: writing registry-mode data to f010 as {registryChunks.Count} chunk(s)...");
            foreach (var chunk in registryChunks)
            {
                var wr = await _connection.TryWriteAsync(f010, chunk, forceWriteWithoutResponse: false);
                Log($"KEY-ESTABLISH: f010 chunk {ToHex(chunk)} -> {(wr.Ok ? "ok" : $"fail: {wr.Detail}")}");
                if (!wr.Ok) return null;
            }
            await Task.Delay(300, ct);

            byte[] selector = [(byte)(keyId >> 8), (byte)(keyId & 0xFF)];
            Log($"KEY-ESTABLISH: writing keyId selector {ToHex(selector)} to f012...");
            var w12 = await _connection.TryWriteAsync(f012, selector, forceWriteWithoutResponse: false);
            Log($"KEY-ESTABLISH: f012 write -> {(w12.Ok ? "ok" : $"fail: {w12.Detail}")}");
            if (!w12.Ok) return null;
            await Task.Delay(150, ct);

            // Step 1: try to recover whatever key the device already has. Read-only - safe to
            // run against an already-working device, which is exactly how this branch was
            // proven on the one real physical unit this project has.
            byte[]? blob = null;
            try
            {
                Log("KEY-ESTABLISH: reading encrypted blob from f011...");
                blob = await DataCarousel.ReadCarouselAsync(async () =>
                {
                    var r = await _connection.TryReadAsync(f011);
                    if (!r.Ok || r.Value is null)
                        throw new InvalidOperationException($"f011 read fail: {r.Detail}");
                    return r.Value;
                });
                Log($"KEY-ESTABLISH: read {blob.Length} encrypted byte(s) from f011: {ToHex(blob)}");
            }
            catch (Exception ex)
            {
                Log($"KEY-ESTABLISH: f011 read failed ({FormatException(ex)}) - device likely has no key yet.");
            }

            if (blob is { Length: > 0 })
            {
                try
                {
                    Log($"KEY-ESTABLISH: IoTS decryptLocalKey masterUUID={masterUuid}...");
                    var recovered = await _iotsCram.DecryptLocalKeyAsync(masterUuid, blob, keyId, ct);
                    SetLocalKey(recovered);
                    if (!await FlushAndReconnectBeforeVerifyAsync(address, ct))
                    {
                        Log("KEY-ESTABLISH: could not re-establish a fresh link to verify the recovered key - aborting.");
                        SetLocalKey(null);
                        return null;
                    }
                    if (await VerifyFreshKeyAsync())
                    {
                        Log("KEY-ESTABLISH: SUCCESS - recovered existing key, verified via local AES CRAM.");
                        return (recovered, false);
                    }
                    Log("KEY-ESTABLISH: recovered key failed local AES CRAM verification.");
                    SetLocalKey(null);
                }
                catch (Exception ex)
                {
                    Log($"KEY-ESTABLISH: decryptLocalKey failed ({FormatException(ex)}).");
                }
            }

            // Step 2: nothing recoverable - mint a brand-new key (vendor's _setNewLocalKey
            // fallback). SAFETY: only reached when allowGenerateNew - see the param doc above.
            // This is the only branch that ever writes key material to the device.
            if (!allowGenerateNew)
            {
                Log("KEY-ESTABLISH: no usable existing key found, and generate-new is not allowed " +
                    "for this device - aborting rather than risk writing a key to a device that " +
                    "may already have a working one.");
                return null;
            }

            Log($"KEY-ESTABLISH: IoTS generateLocalKey masterUUID={masterUuid} keyId={keyId}...");
            var newKey = await _iotsCram.GenerateLocalKeyAsync(masterUuid, keyId, central, ct);
            Log($"KEY-ESTABLISH: server returned a new {newKey.Length}-byte key.");

            var keyChunks = DataCarousel.BuildChunks(newKey, 16);
            Log($"KEY-ESTABLISH: writing new key to f011 as {keyChunks.Count} chunk(s)...");
            foreach (var chunk in keyChunks)
            {
                var wr = await _connection.TryWriteAsync(f011, chunk, forceWriteWithoutResponse: false);
                Log($"KEY-ESTABLISH: f011 chunk {ToHex(chunk)} -> {(wr.Ok ? "ok" : $"fail: {wr.Detail}")}");
                if (!wr.Ok) return null;
            }

            SetLocalKey(newKey);
            if (!await FlushAndReconnectBeforeVerifyAsync(address, ct))
            {
                Log("KEY-ESTABLISH: could not re-establish a fresh link to verify the new key - aborting.");
                SetLocalKey(null);
                return null;
            }
            if (await VerifyFreshKeyAsync())
            {
                Log("KEY-ESTABLISH: SUCCESS - new key verified via local AES CRAM.");
                return (newKey, true);
            }

            Log("KEY-ESTABLISH: new key written to device but local AES CRAM verification failed.");
            SetLocalKey(null);
            return null;
        }
        catch (Exception ex)
        {
            Log($"KEY-ESTABLISH: failed ({FormatException(ex)})");
            SetLocalKey(null);
            return null;
        }
    }

    /// <summary>
    /// A local-CRAM verification right after the f010/f012/f011 key-recovery writes reliably
    /// gets ATT 0x03 (Write Not Permitted) on the very first f005 write of the fresh CRAM
    /// handshake - already diagnosed elsewhere in this class (see <see cref="_needSessionFlush"/>
    /// and <see cref="PurgeAndRecoverAsync"/>'s doc comment: "f010 writes ok, then f005 still ATT
    /// 0x03"). The device's CRAM session slot needs a real stopCommunication + disconnect +
    /// settle + reconnect between the key-recovery writes and any new CRAM attempt on the same
    /// link, exactly like the phone app's own recovery path - continuing to reuse the live
    /// connection is not survivable. Mirrors <see cref="PurgeAndRecoverAsync"/>'s teardown/settle
    /// timing without its UI-facing side effects (this runs inside a throwaway KEY-ESTABLISH
    /// session, not the normal control session).
    /// </summary>
    private async Task<bool> FlushAndReconnectBeforeVerifyAsync(ulong address, CancellationToken ct)
    {
        await TryFlushDeviceSessionAsync();
        try { _connection.SetMaintainConnection(false); } catch { /* ignore */ }
        _characteristicsByUuid.Clear();
        _gattReady = false;
        try { _connection.Dispose(); } catch { /* ignore */ }

        Log("KEY-ESTABLISH: waiting 5s for device session teardown, then 1s settle before verifying...");
        await Task.Delay(5000, ct);
        await Task.Delay(1000, ct);

        await ConnectToAddressAsync(address, resetAuthBackoff: true, runPrimingAndAuto: false);
        for (var i = 0; i < 20 && !_gattReady && !ct.IsCancellationRequested; i++)
            await Task.Delay(300, ct);
        return _gattReady;
    }

    /// <summary>
    /// Local-key probe aligned to the 2026-07-24 phone HCI order:
    /// cloud CRAM → write f012 selector → read f011 carousel.
    /// Skips IoTS key APIs (use <see cref="EstablishLocalKeyAsync"/> for full decrypt).
    /// Never writes key material to the device.
    /// </summary>
    /// <returns>
    /// Raw bytes read from f011 (carousel-reassembled when headers look like carousel),
    /// or null if every attempt failed. Not a plaintext key - just whatever the device
    /// returned while Link was held.
    /// </returns>
    public async Task<byte[]?> ProbeLocalKeyBleOnlyAsync(ulong address, CancellationToken ct = default)
    {
        Log("KEY-BLE: starting probe (cloud CRAM + f012/f011 read; no key-API IoTS). Hold Link.");
        Log("KEY-BLE: phone HCI order = cloud CRAM → (registry f010) → f012 selector → f011 carousel.");

        _suppressAutoAuth = true;
        try
        {
            return await ProbeLocalKeyBleOnlyCoreAsync(address, ct);
        }
        finally
        {
            _suppressAutoAuth = false;
        }
    }

    private async Task<byte[]?> ProbeLocalKeyBleOnlyCoreAsync(ulong address, CancellationToken ct)
    {
        if (!IsConnected || _connectedAddress != address)
        {
            await ConnectToAddressAsync(address, resetAuthBackoff: true, runPrimingAndAuto: false);
        }
        for (var i = 0; i < 20 && !_gattReady && !ct.IsCancellationRequested; i++)
        {
            await Task.Delay(300, ct);
        }
        if (!_gattReady)
        {
            Log("KEY-BLE: GATT service discovery never completed - aborting.");
            return null;
        }

        if (!_characteristicsByUuid.TryGetValue(Uuid_F000, out var f000) ||
            !_characteristicsByUuid.TryGetValue(Uuid_F004, out var f004) ||
            !_characteristicsByUuid.TryGetValue(Uuid_F005, out var f005) ||
            !_characteristicsByUuid.TryGetValue(Uuid_F011, out var f011) ||
            !_characteristicsByUuid.TryGetValue(Uuid_F012, out var f012))
        {
            Log("KEY-BLE: missing f000/f004/f005/f011/f012 - aborting.");
            return null;
        }
        _characteristicsByUuid.TryGetValue(Uuid_F010, out var f010);
        Log($"KEY-BLE: chars present f010={(f010 is not null)} f011 f012 ok");
        if (f010 is not null) Log($"KEY-BLE: f010 props={f010.Properties}");
        Log($"KEY-BLE: f011 props={f011.Properties}");
        Log($"KEY-BLE: f012 props={f012.Properties}");

        // Phone does cloud CRAM before any f010/f011/f012 key ops (~384 ms RTT in capture).
        var cramOk = await TryCloudCramOnlyAsync(f000, f004, f005, ct);
        if (!cramOk)
        {
            // ATT 0x03 on f005 usually means leftover local-key phase from the prior control
            // session. One quiet reconnect after a short settle, then retry CRAM once.
            Log("KEY-BLE: cloud CRAM failed — settling 3s, reconnecting once, retrying CRAM...");
            await TeardownAsync("KEY-BLE CRAM retry");
            await Task.Delay(3000, ct);
            await ConnectToAddressAsync(address, resetAuthBackoff: true, runPrimingAndAuto: false);
            for (var i = 0; i < 20 && !_gattReady && !ct.IsCancellationRequested; i++)
                await Task.Delay(300, ct);
            if (!_gattReady ||
                !_characteristicsByUuid.TryGetValue(Uuid_F000, out f000) ||
                !_characteristicsByUuid.TryGetValue(Uuid_F004, out f004) ||
                !_characteristicsByUuid.TryGetValue(Uuid_F005, out f005) ||
                !_characteristicsByUuid.TryGetValue(Uuid_F011, out f011) ||
                !_characteristicsByUuid.TryGetValue(Uuid_F012, out f012))
            {
                Log("KEY-BLE: reconnect after CRAM failure did not restore GATT — aborting.");
                return null;
            }
            _characteristicsByUuid.TryGetValue(Uuid_F010, out f010);
            cramOk = await TryCloudCramOnlyAsync(f000, f004, f005, ct);
            if (!cramOk)
            {
                Log("KEY-BLE: cloud CRAM failed twice — aborting (will not spin on a dead link).");
                return null;
            }
        }

        {
            var baseline = await _connection.TryReadAsync(f011);
            Log($"KEY-BLE: baseline f011 read (post-CRAM, pre-select) -> {(baseline.Ok ? $"ok {baseline.Value!.Length}B: {ToHex(baseline.Value)}" : $"fail: {baseline.Detail}")}");
        }

        // Phone HCI (2026-07-24): after cloud CRAM, write registry carousel to f010, then
        // f012=0001, then read f011. It does NOT write f010=0x80 here — that is
        // resetConnectionWithoutDisconnecting and likely exits Link/registration mode
        // (our 06:44 run: f012 write OK, f011 read ATT 0x02 every attempt after f010=80).
        if (_characteristicsByUuid.TryGetValue(Uuid_FFFF, out var ffff))
        {
            try
            {
                await _connection.SubscribeAsync(ffff);
                Log("KEY-BLE: CCCD ffff subscribed (phone notifies 18 00 after cloud CRAM).");
            }
            catch (Exception ex)
            {
                Log($"KEY-BLE: CCCD ffff failed ({FormatException(ex)}) - continuing");
            }
        }

        const int keyId = 1;
        byte[] selector = [(byte)(keyId >> 8), (byte)(keyId & 0xFF)];
        byte[]? bestBlob = null;

        for (var attempt = 1; attempt <= 6 && !ct.IsCancellationRequested; attempt++)
        {
            if (!_connection.IsConnected || !_gattReady)
            {
                Log($"KEY-BLE: link dropped before attempt {attempt} — aborting retries.");
                break;
            }

            Log($"KEY-BLE: attempt {attempt}/6 (no f010=80; Link must keep registration open)...");

            var w12 = await _connection.TryWriteAsync(f012, selector, forceWriteWithoutResponse: false);
            Log($"KEY-BLE: f012 write selector {ToHex(selector)} (with-response) -> {(w12.Ok ? "ok" : $"fail: {w12.Detail}")}");
            if (!w12.Ok)
            {
                if (IsDisposedFailure(w12.Detail))
                {
                    Log("KEY-BLE: connection disposed — aborting.");
                    break;
                }
                var w12wor = await _connection.TryWriteAsync(f012, selector, forceWriteWithoutResponse: true);
                Log($"KEY-BLE: f012 write selector {ToHex(selector)} (WoR) -> {(w12wor.Ok ? "ok" : $"fail: {w12wor.Detail}")}");
                if (!w12wor.Ok)
                {
                    if (IsDisposedFailure(w12wor.Detail)) break;
                    await Task.Delay(500, ct);
                    continue;
                }
            }

            await Task.Delay(150, ct);

            var r11 = await _connection.TryReadAsync(f011);
            if (!r11.Ok || r11.Value is null)
            {
                Log($"KEY-BLE: f011 read -> fail: {r11.Detail}");
                if (IsDisposedFailure(r11.Detail)) break;
                await Task.Delay(500, ct);
                continue;
            }

            Log($"KEY-BLE: f011 first chunk {r11.Value.Length}B: {ToHex(r11.Value)}");

            byte[] blob;
            var header = r11.Value[0];
            var blockNo = header & 0x0F;
            if (r11.Value.Length >= 1 && blockNo >= 1 && blockNo <= 15)
            {
                try
                {
                    var first = r11.Value;
                    var gotFirst = false;
                    blob = await DataCarousel.ReadCarouselAsync(async () =>
                    {
                        if (!gotFirst)
                        {
                            gotFirst = true;
                            return first;
                        }
                        var next = await _connection.TryReadAsync(f011);
                        if (!next.Ok || next.Value is null)
                        {
                            throw new InvalidOperationException($"Carousel continue fail: {next.Detail}");
                        }
                        Log($"KEY-BLE: f011 next chunk {next.Value.Length}B: {ToHex(next.Value)}");
                        return next.Value;
                    });
                    Log($"KEY-BLE: carousel reassembled {blob.Length}B: {ToHex(blob)}");
                }
                catch (Exception ex)
                {
                    Log($"KEY-BLE: carousel reassembly failed ({FormatException(ex)}); keeping first chunk only.");
                    blob = r11.Value;
                }
            }
            else
            {
                blob = r11.Value;
                Log("KEY-BLE: first chunk does not look like carousel header - treating as raw blob.");
            }

            bestBlob = blob;
            Log($"KEY-BLE: SUCCESS on attempt {attempt} - got {blob.Length} byte(s) from f011 (encrypted; IoTS decryptLocalKey currently HTTP 400).");
            return blob;
        }

        // If Link-held read still ATT 0x02, try replaying the phone's captured registry-mode
        // f010 chunks once (may be session-specific; diagnostic only).
        if (bestBlob is null && f010 is not null && _connection.IsConnected)
        {
            Log("KEY-BLE: f011 still closed — trying phone-captured f010 registry chunks once...");
            byte[][] phoneRegistryChunks =
            [
                Convert.FromHexString("0169FCEE77CAF090EAD51795F25DFDD70A"),
                Convert.FromHexString("824895C813ED4B678EA7C7CA2576D5C49D"),
            ];
            var wroteOk = true;
            foreach (var chunk in phoneRegistryChunks)
            {
                var wr = await _connection.TryWriteAsync(f010, chunk, forceWriteWithoutResponse: false);
                Log($"KEY-BLE: f010 registry chunk {ToHex(chunk)} -> {(wr.Ok ? "ok" : $"fail: {wr.Detail}")}");
                if (!wr.Ok) { wroteOk = false; break; }
            }
            if (wroteOk)
            {
                await Task.Delay(200, ct);
                var w12 = await _connection.TryWriteAsync(f012, selector, forceWriteWithoutResponse: false);
                Log($"KEY-BLE: f012 after registry -> {(w12.Ok ? "ok" : $"fail: {w12.Detail}")}");
                if (w12.Ok)
                {
                    var r11 = await _connection.TryReadAsync(f011);
                    Log($"KEY-BLE: f011 after registry -> {(r11.Ok ? $"ok {r11.Value!.Length}B: {ToHex(r11.Value)}" : $"fail: {r11.Detail}")}");
                    if (r11.Ok && r11.Value is not null)
                    {
                        bestBlob = r11.Value;
                        Log("KEY-BLE: got f011 bytes after registry replay (may still need carousel continue).");
                        return bestBlob;
                    }
                }
            }
        }

        Log(bestBlob is null
            ? "KEY-BLE: all attempts failed - no f011 payload. Confirm Link is held (green flashing) for the whole run; registry IoTS is still unavailable."
            : "KEY-BLE: finished without a clean success.");
        return bestBlob;
    }

    private static bool IsDisposedFailure(string? detail) =>
        detail is not null && detail.Contains("ObjectDisposedException", StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// Cloud IoTS CRAM only (phase 1) — no selectKey, no local AES. Matches the phone's
    /// pre-recovery auth so f010/f011/f012 key ops see an authenticated session.
    /// </summary>
    private async Task<bool> TryCloudCramOnlyAsync(
        GattCharacteristicInfo f000,
        GattCharacteristicInfo f004,
        GattCharacteristicInfo f005,
        CancellationToken ct)
    {
        var masterUuid = ResolveMasterUuid();
        if (masterUuid is null)
        {
            Log("KEY-BLE: cannot resolve masterUUID for cloud CRAM.");
            return false;
        }

        try
        {
            await _connection.WriteAsync(f000, PrimingProtocolConstant, forceWriteWithoutResponse: true);
            Log($"KEY-BLE: f000 = {ToHex(PrimingProtocolConstant)}");
            await Task.Delay(40, ct);

            var deviceChallenge = await _connection.ReadAsync(f004);
            if (deviceChallenge.Length != 16)
            {
                Log($"KEY-BLE: f004 challenge length {deviceChallenge.Length}, expected 16.");
                return false;
            }
            Log($"KEY-BLE: f004 challenge = {ToHex(deviceChallenge)}");

            Log($"KEY-BLE: IoTS getChallenge masterUUID={masterUuid}");
            var cloud = await _iotsCram.GetChallengeAsync(masterUuid, deviceChallenge, ct);
            Log($"KEY-BLE: serverResponse  = {ToHex(cloud.ServerResponse)}");
            Log($"KEY-BLE: serverChallenge = {ToHex(cloud.ServerChallenge)}");

            await _connection.WriteAsync(f005, cloud.ServerResponse);
            await _connection.WriteAsync(f004, cloud.ServerChallenge);
            var deviceResponse = await _connection.ReadAsync(f005);
            Log($"KEY-BLE: f005 deviceResponse = {ToHex(deviceResponse)}");
            await _iotsCram.VerifyResponseAsync(masterUuid, cloud.ServerChallenge, deviceResponse, ct);
            Log("KEY-BLE: IoTS verifyResponse OK (cloud CRAM complete).");
            return true;
        }
        catch (Exception ex)
        {
            Log($"KEY-BLE: cloud CRAM failed ({FormatException(ex)})");
            return false;
        }
    }

    private async Task<bool> VerifyFreshKeyAsync()
    {
        _primingSucceeded = false;
        _nextAuthAttempt = DateTimeOffset.MinValue;
        await RunPrimingSequenceAsync();
        return _primingSucceeded;
    }

    /// <summary>
    /// Tries writing a single byte (guardian.js's GUARDIAN_LKEY_ID default of 1) instead of
    /// the key itself. Testing showed a candidate rejecting both 16- and 17-byte writes with
    /// ATT "Invalid Attribute Value Length" specifically - not a permission error, a length
    /// one - which is consistent with this characteristic being a small "which key slot"
    /// selector (the binary's adjacent "keyId" string) rather than the key-bytes target.
    /// </summary>
    private async Task<bool> PairKeyIdAsync()
    {
        var info = PairingCharacteristic;
        if (info is null) return false;
        try
        {
            byte[] keyIdByte = [0x01];
            Log($"Pairing (keyId probe): writing 1 byte to {info.Uuid}: {ToHex(keyIdByte)}");
            await _connection.WriteAsync(info, keyIdByte);
            Log("KeyId write complete.");
            return true;
        }
        catch (Exception ex)
        {
            Log($"KeyId write failed: {FormatException(ex)}");
            _lastWriteWasInterrupted = IsConnectionInterruption(ex);
            return false;
        }
    }

    /// <summary>
    /// Runs Pair immediately followed by Get Status with no human in the loop, using whichever
    /// characteristics are currently pinned (manually, or by <see cref="AutoTrialCycleAsync"/>).
    /// </summary>
    private async Task AutoPairAndTestAsync()
    {
        Log("Auto Pair + Get Status: starting immediately (no manual clicks) to fit inside the connected window...");
        await PairAsync();
        await SendCommandAsync(GuardianProtocol.BuildGetStatusMessage(), "Get Status");
    }

    /// <summary>Rolling per-message sequence byte for the chunk-header framing (see
    /// <see cref="GuardianChunking"/>) - separate from the 32-bit protocol counter inside
    /// the encrypted payload. Wraps mod 64; the real capture never showed 0, so this stays
    /// in [1,63].</summary>
    private byte _chunkSequence = 1;

    public enum CommandResult
    {
        Ok,
        Rejected,
        Timeout,
        Failed,

        /// <summary>
        /// The device never sent a transport ACK (00000013) for our outbound block, even after
        /// retransmits. The BLE data-plane is stalled (seen right after fan-speed changes — the
        /// motor transient briefly knocks the MCU offline). Distinct from Timeout (block was
        /// ACKed but no ASPE response) so callers can recover immediately instead of wasting
        /// time re-sending into a dead plane.
        /// </summary>
        TransportStall,
    }

    public enum AwaitKind
    {
        /// <summary>SET_DATA: DataResponse success, or ASPE Response error.</summary>
        SetAck,
        /// <summary>GET_DATA: wait for InputReport with DEVICE_STATUS (not just DataResponse).</summary>
        StatusReport,
    }

    /// <summary>
    /// SET_DATA only returns a DataResponse ACK (no DEVICE_STATUS body). Wait for that
    /// ACK before Get Status — and skip refresh on timeout/reject. Pipelining after a
    /// silent SET caused ErrRequestRejected (0x06) and wedged Power On / UV On.
    /// </summary>
    public async Task<bool> SendAndRefreshAsync(
        byte[] aspePayload,
        string label,
        GuardianProtocol.Status? optimistic = null,
        int settleMs = 250,
        bool refreshStatus = true)
    {
        var result = await SendCommandAsync(aspePayload, label, AwaitKind.SetAck);
        if (result != CommandResult.Ok)
        {
            // Snap UI back to last confirmed device state (phone restores previous UI on SET fail).
            if (_lastStatus is { } s)
            {
                StatusChanged?.Invoke(s, "Live from device");
            }
            // Phone does NOT tear the session on a failed SET — it keeps the link and the
            // next getStatus() poll discovers whether the plane is still alive. Mirror that
            // with an immediate soft probe so one silent command isn't "game over".
            await TrySoftRecoverStatusAsync(label);
            return false;
        }

        // Device already applied the SET. Update the dashboard immediately so we don't
        // stay wrong if Get Status times out.
        if (optimistic is { } expected)
            UpdateStatus(expected, refreshStatus ? "Accepted — confirming…" : "Accepted");

        if (!refreshStatus)
            return true;

        await Task.Delay(Math.Max(100, settleMs));

        // Refresh failures must NOT count toward auto-Recover — the SET already succeeded.
        // A silent Get Status after UV On previously triggered a full session purge.
        var statusResult = await SendCommandAsync(
            GuardianProtocol.BuildGetStatusMessage(),
            "Get Status",
            AwaitKind.StatusReport,
            countTowardRecover: false);
        if (statusResult != CommandResult.Ok)
        {
            Log("  (status refresh timed out after successful SET — retrying once)");
            await Task.Delay(500);
            statusResult = await SendCommandAsync(
                GuardianProtocol.BuildGetStatusMessage(),
                "Get Status retry",
                AwaitKind.StatusReport,
                countTowardRecover: false);
        }
        if (statusResult != CommandResult.Ok && optimistic is not null)
            UpdateStatus(optimistic, "Accepted (status refresh timed out)");

        // SET succeeded — treat as OK even if status refresh is silent.
        return true;
    }

    /// <summary>
    /// Sends a control change like the phone (bundled SET_DATA + DataResponse Success).
    /// No preflight Get Status — that doubled traffic and did not prevent stalls (plane can
    /// die between probe and SET, or the probe itself is what first notices a dead plane and
    /// burns ~12s in recover before the real command). On TransportStall we recover and
    /// reapply once, which is the Windows stand-in for the phone's fresh _startDataCommunication.
    /// </summary>
    public async Task<bool> SetStatusLikePhoneAsync(GuardianProtocol.Status desired, string label)
    {
        void Note(string text) => NoteChanged?.Invoke(text);

        // Phone: POWER OFF -> POWER OFF is dropped.
        if (_lastStatus is { Power: false } && !desired.Power)
            return true;

        // Build the phone's bundle: full desired state, power first. While auto is on the
        // device ignores wind, so omit wind in that case (matches control.html).
        var bundle = desired.Power
            ? GuardianProtocol.BuildSetStatusMessage(
                power: true,
                auto: desired.Auto,
                wind: desired.Auto ? (int?)null : desired.Wind,
                timer: desired.Timer,
                uv: desired.Uv)
            : GuardianProtocol.BuildSetStatusMessage(power: false);

        // refreshTimerStop() — don't let a background poll race the SET.
        _pauseStatusPoll = true;
        try
        {
            // Read timeout mirrors the phone's 15s (_createDataBlockBuffer: 30 × 500ms).
            var result = await SendCommandAsync(
                bundle, label, AwaitKind.SetAck, countTowardRecover: false, timeoutMs: 15000);

            if (result == CommandResult.Ok)
            {
                UpdateStatus(desired, "");
                Note("");
                _consecutiveCommandFailures = 0;
                _consecutiveStatusFailures = 0;
                return true;
            }

            // TransportStall = BLE data-plane went silent. Recover + reapply once.
            if (result == CommandResult.TransportStall)
            {
                Log($"SET '{label}' transport-stalled — recovering then reapplying.");
                Note($"{label}: link stalled — recovering…");
                await PurgeAndRecoverAsync($"transport stall on '{label}'");
                DashboardCommandBusy = true;
                if (!await WaitForSessionReadyAsync(TimeSpan.FromSeconds(30)))
                {
                    Note($"{label} failed — tap Recover.");
                    return false;
                }

                var retry = await SendCommandAsync(
                    bundle, $"{label} (after recover)", AwaitKind.SetAck,
                    countTowardRecover: false, timeoutMs: 15000);
                if (retry == CommandResult.Ok)
                {
                    UpdateStatus(desired, "");
                    Note("");
                    _consecutiveCommandFailures = 0;
                    _consecutiveStatusFailures = 0;
                    return true;
                }

                Log($"SET '{label}' still failed after recover ({retry}).");
                if (_lastStatus is { } s2) UpdateStatus(s2, "Live from device");
                Note($"{label} didn't go through — try again.");
                return false;
            }

            Log($"SET '{label}' failed ({result}) — reverting UI; poll continues.");
            if (_lastStatus is { } s) UpdateStatus(s, "Live from device");
            Note($"{label} didn't go through — try again.");
            return false;
        }
        finally
        {
            _lastStatusPoll = DateTimeOffset.Now;
            _pauseStatusPoll = false;
        }
    }

    /// <summary>Send a Get Status and return the freshly-parsed device state, or null if it didn't answer.</summary>
    private async Task<GuardianProtocol.Status?> GetFreshStatusAsync(string label, int timeoutMs = 6000)
    {
        var r = await SendCommandAsync(
            GuardianProtocol.BuildGetStatusMessage(),
            label,
            AwaitKind.StatusReport,
            countTowardRecover: false,
            timeoutMs: timeoutMs);
        return r == CommandResult.Ok ? _lastStatus : null;
    }

    /// <summary>Wait (bounded) for a fresh authenticated session after a recover before reapplying.</summary>
    private async Task<bool> WaitForSessionReadyAsync(TimeSpan timeout)
    {
        var deadline = DateTimeOffset.Now + timeout;
        while (DateTimeOffset.Now < deadline)
        {
            if (_primingSucceeded && _connection.IsConnected && DataCharacteristic is not null && _localKey is not null)
                return true;
            await Task.Delay(300);
        }
        return _primingSucceeded && _connection.IsConnected && DataCharacteristic is not null && _localKey is not null;
    }

    private TaskCompletionSource<CommandResult>? _responseWaiter;
    // Transport-layer ACK waiter. The device acks a fully-received outbound data block on
    // 00000013 (didReceiveDataChunkOutputAck: in the phone). The phone waits ~100ms for it
    // and retransmits the byte-identical block up to 4 times if it's missing. That
    // retransmit is the reliability layer we were missing: a dropped Write-Without-Response
    // chunk used to silently fail the whole command.
    private TaskCompletionSource<bool>? _ackWaiter;
    private AwaitKind _awaitKind;
    private GuardianProtocol.Status? _lastStatus;
    /// <summary>Last status while powered on — Power Off reports wind=0, so we keep this for Power On restore.</summary>
    private GuardianProtocol.Status? _lastOnSettings;
    private readonly SemaphoreSlim _sendLock = new(1, 1);

    private byte[] BuildPowerOnMessage()
    {
        // Kept for Control-tab / experiments: power only. Mode restore is done by the
        // dashboard Power On handler as separate SETs after a successful power-true.
        return GuardianProtocol.BuildSetPower(true);
    }

    /// <summary>Overlay SET fields onto the last known status so the UI can update before Get Status.</summary>
    public GuardianProtocol.Status PatchStatus(
        bool? power = null, bool? auto = null, int? wind = null, int? timer = null, bool? uv = null)
    {
        var s = _lastStatus ?? _lastOnSettings ?? new GuardianProtocol.Status
        {
            Power = true,
            Wind = 3,
            Auto = false,
            Timer = 0,
            Uv = false,
        };
        return s with
        {
            Power = power ?? s.Power,
            Auto = auto ?? s.Auto,
            Wind = wind ?? s.Wind,
            Timer = timer ?? s.Timer,
            Uv = uv ?? s.Uv,
        };
    }

    public async Task<CommandResult> SendCommandAsync(
        byte[] aspePayload,
        string label,
        AwaitKind? waitFor = null,
        bool countTowardRecover = true,
        int timeoutMs = 15000)
    {
        var info = DataCharacteristic;
        if (info is null || _localKey is null) return CommandResult.Failed;

        await _sendLock.WaitAsync();
        var resumeKeepAlive = _keepAliveTimer.Enabled;
        _keepAliveTimer.Stop();
        try
        {
            TaskCompletionSource<CommandResult>? waiter = null;
            if (waitFor is { } kind)
            {
                waiter = new TaskCompletionSource<CommandResult>(TaskCreationOptions.RunContinuationsAsynchronously);
                _awaitKind = kind;
                _responseWaiter = waiter;
            }
            else
            {
                _responseWaiter = null;
            }

            var counter = _counter;
            var raw = GermGuardianCrypto.BuildRawCommand(counter, aspePayload);
            var encoded = GermGuardianCrypto.Encode(raw, _localKey);
            // Build the chunks ONCE. Every retransmit must be byte-identical (same counter,
            // same chunk sequence) exactly like the phone's ZEDataBlock.getRawData — it does
            // not re-encrypt or re-number on resend.
            var chunks = GuardianChunking.BuildChunks(encoded, _chunkSequence);
            Log(
                $"SENT {label} (counter=0x{counter:X8}) aspe={ToHex(aspePayload)} " +
                $"raw={ToHex(raw)} → {chunks.Count} chunk(s) seq={_chunkSequence}");

            // Transport ACK + retransmit, mirroring the phone's ZEDataBlockSenderImpl:
            // send the block, wait ~100ms for the 00000013 ACK, and if it never arrives
            // resend the identical block. Up to 5 total attempts. A dropped
            // Write-Without-Response chunk (our old "silent" failure) is now recovered
            // instead of poisoning the whole command.
            const int ackDeadlineMs = 400;   // phone uses 100ms; WinRT notify path is slower (saw ~230ms)
            const int maxSendAttempts = 8;    // ~3.2s of retransmits — long enough to ride out a
                                              // brief motor-transient stall without a full recover.
            bool transportAcked = false;
            for (var attempt = 1; attempt <= maxSendAttempts && !transportAcked; attempt++)
            {
                // Keep the same waiter across attempts so a late ACK from attempt N can
                // still complete attempt N+1 instead of being dropped on reset (which
                // caused needless retransmits of the same counter).
                if (attempt == 1 || _ackWaiter is null || _ackWaiter.Task.IsCompleted)
                    _ackWaiter = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
                if (attempt > 1)
                    Log($"  (no transport ACK — retransmit attempt {attempt}/{maxSendAttempts})");
                foreach (var chunk in chunks)
                {
                    await _connection.WriteAsync(info, chunk, forceWriteWithoutResponse: true);
                    if (attempt == 1) Log($"  chunk: {ToHex(chunk)}");
                }
                var ackDone = await Task.WhenAny(_ackWaiter.Task, Task.Delay(ackDeadlineMs));
                transportAcked = ackDone == _ackWaiter.Task && _ackWaiter.Task.IsCompletedSuccessfully && _ackWaiter.Task.Result;
            }
            _ackWaiter = null;

            if (!transportAcked)
            {
                // The device never acknowledged the block on 00000013 after 5 attempts, so it
                // almost certainly never processed it. Do NOT advance the counter/sequence —
                // the next attempt (manual or auto) can safely reuse this counter because the
                // device's last-accepted counter hasn't moved. This is what avoids EE 06.
                Log($"  '{label}': no transport ACK after {maxSendAttempts} attempts — treating as not delivered.");
                if (countTowardRecover)
                    NoteCommandFailure($"'{label}' no transport ACK");
                return CommandResult.TransportStall;
            }

            // Wrap at GuardianChunking.MaxSafeSequence (15), NOT the wire format's full
            // 6-bit range (63) — see that constant's doc comment and
            // REVERSE_ENGINEERING.md's "Vendor BLE chunk framing" section for the
            // session.log evidence (six independent connections, all dying the instant
            // this counter reached 16).
            _chunkSequence = (byte)((_chunkSequence % GuardianChunking.MaxSafeSequence) + 1);
            // Counter stays monotonic — this is exactly what the phone's
            // ZEDeviceInner.counterOfSend does (read, then +1, no rollback). The device
            // accepts any strictly-increasing counter, so never reuse one after a timeout
            // (reusing it is what actually causes EE 06 Rejected on the next command).
            _counter = counter + 1;

            if (waiter is null) return CommandResult.Ok;

            var completed = await Task.WhenAny(waiter.Task, Task.Delay(Math.Max(500, timeoutMs)));
            if (completed != waiter.Task)
            {
                Log($"  (no response to '{label}' within {timeoutMs}ms)");
                if (countTowardRecover)
                    NoteCommandFailure($"'{label}' timeout");
                return CommandResult.Timeout;
            }

            var result = waiter.Task.Result;
            if (result == CommandResult.Ok)
            {
                // Successful user SET / response clears the failure streak.
                if (countTowardRecover)
                {
                    _consecutiveCommandFailures = 0;
                    _consecutiveStatusFailures = 0;
                    _pauseStatusPoll = false;
                }
            }
            else
            {
                if (countTowardRecover)
                    NoteCommandFailure($"'{label}' -> {result}");
            }
            return result;
        }
        catch (Exception ex)
        {
            Log($"Send '{label}' failed: {FormatException(ex)}");
            _lastWriteWasInterrupted = IsConnectionInterruption(ex);
            if (countTowardRecover)
                NoteCommandFailure($"'{label}' threw");
            return CommandResult.Failed;
        }
        finally
        {
            _responseWaiter = null;
            _ackWaiter = null;
            if (resumeKeepAlive) _keepAliveTimer.Start();
            _sendLock.Release();
        }
    }

    private void NoteCommandFailure(string detail)
    {
        if (_recoverInProgress || !_primingSucceeded) return;
        _consecutiveCommandFailures++;
        Log($"RECOVER: command failure #{_consecutiveCommandFailures} ({detail})");
        // Do NOT permanently pause status polls and do NOT auto-disconnect here.
        // The phone keeps the authenticated session after a failed SET and lets the next
        // getStatus() decide whether the plane is alive. Soft probe is triggered from
        // SendAndRefreshAsync; background polls continue unless status fails repeatedly.
        NoteChanged?.Invoke("Command timed out — checking session…");
    }

    /// <summary>
    /// Phone-style soft recovery after a failed SET: keep the GATT/CRAM session and issue
    /// a fresh Get Status. If that works, the session is fine and the user can retry.
    /// Only after <see cref="MaxStatusFailuresBeforeRecover"/> consecutive status misses
    /// do we escalate to a full f010 stop + reconnect (which used to be "game over").
    /// </summary>
    private async Task<bool> TrySoftRecoverStatusAsync(string failedLabel)
    {
        if (_recoverInProgress || !_primingSucceeded || !_connection.IsConnected)
            return false;

        Log($"RECOVER: soft probe after '{failedLabel}' — Get Status (keep session).");
        void Note(string text) => NoteChanged?.Invoke(text);
        Note("Command failed — checking if session is still alive…");

        await Task.Delay(400);

        var result = await SendCommandAsync(
            GuardianProtocol.BuildGetStatusMessage(),
            "Soft recover Get Status",
            AwaitKind.StatusReport,
            countTowardRecover: false,
            timeoutMs: 8000);

        if (result == CommandResult.Ok)
        {
            _consecutiveCommandFailures = 0;
            _consecutiveStatusFailures = 0;
            _pauseStatusPoll = false;
            Log("RECOVER: soft probe OK — session still alive; retry the command.");
            Note("Session OK — try that command again.");
            return true;
        }

        _consecutiveStatusFailures++;
        Log(
            $"RECOVER: soft probe failed ({_consecutiveStatusFailures}/{MaxStatusFailuresBeforeRecover}).");

        if (_consecutiveStatusFailures >= MaxStatusFailuresBeforeRecover)
        {
            Log("RECOVER: too many status failures — escalating to full session reset.");
            Note("Session dead — recovering…");
            await PurgeAndRecoverAsync(
                $"soft probe failed {_consecutiveStatusFailures}x after '{failedLabel}'");
            return false;
        }

        var msg =
            $"Still not responding ({_consecutiveStatusFailures}/{MaxStatusFailuresBeforeRecover}). " +
            "Retry — recovery kicks in automatically if it keeps failing.";
        Note(msg);
        return false;
    }

    // ---- Real protocol constants, confirmed by capturing and decrypting real traffic
    // between the phone app and the purifier (sysdiagnose + PacketLogger) - see README.md
    // "The real protocol" section for the full derivation. ----

    private static readonly Guid Uuid_F000 = Guid.Parse("0000f000-24f6-4000-a000-000000000000");
    private static readonly Guid Uuid_F004 = Guid.Parse("0000f004-24f6-4000-a000-000000000000");
    private static readonly Guid Uuid_F005 = Guid.Parse("0000f005-24f6-4000-a000-000000000000");
    // Phone SDK's _charDisconnectCommand. Write 0x80 = resetConnectionWithoutDisconnecting
    // (resets the device session state machine), 0x00 = normal stopCommunication teardown.
    // Fresh-pair HCI (2026-07-24) also carousel-writes registry-mode multi-packet payloads here.
    private static readonly Guid Uuid_F010 = Guid.Parse("0000f010-24f6-4000-a000-000000000000");
    /// <summary>Encrypted localKey carousel (READ). Fresh-pair HCI 2026-07-24:
    /// after f012=0001, phone reads 17B blocks 01/02/83 from this characteristic.</summary>
    private static readonly Guid Uuid_F011 = Guid.Parse("0000f011-24f6-4000-a000-000000000000");
    /// <summary>Local-key slot selector (WRITE). Same characteristic used for normal reconnect
    /// selectKey: WriteReq 00 01. Does not carry the key blob — that is read from f011.</summary>
    private static readonly Guid Uuid_F012 = Guid.Parse("0000f012-24f6-4000-a000-000000000000");
    private static readonly Guid Uuid_FFFF = Guid.Parse("0000ffff-24f6-4000-a000-000000000000");
    private static readonly Guid Uuid_FFFE = Guid.Parse("0000fffe-24f6-4000-a000-000000000000");
    private static readonly Guid Uuid_00000010 = Guid.Parse("00000010-24f6-4000-a000-000000000000"); // device -> phone data
    private static readonly Guid Uuid_00000011 = Guid.Parse("00000011-24f6-4000-a000-000000000000"); // phone -> device ack
    private static readonly Guid Uuid_00000012 = Guid.Parse("00000012-24f6-4000-a000-000000000000"); // phone -> device data
    private static readonly Guid Uuid_00000013 = Guid.Parse("00000013-24f6-4000-a000-000000000000"); // device -> phone ack

    /// <summary>
    /// Fixed 4-byte constant written to 0000f000 as the first step of the priming
    /// sequence - confirmed identical across 4 separate occurrences in a real capture,
    /// minutes apart, so this is a protocol constant, not a nonce.
    /// </summary>
    private static readonly byte[] PrimingProtocolConstant = [0x8D, 0xC4, 0xF3, 0xEE];

    private readonly IotsCramClient _iotsCram = new();
    private Guid? _jm1ServiceUuid;

    /// <summary>
    /// Authenticated bring-up matching the working path: cloud CRAM → bring-up/selectKey →
    /// localKey AES CRAM → data-plane CCCDs. Auth failures back off so we do not thrash
    /// the ~3.4s WinRT connection window.
    /// </summary>
    private async Task RunPrimingSequenceAsync()
    {
        if (_primingInProgress)
        {
            Log("AUTH: skipped — priming already in progress.");
            return;
        }

        if (!_gattReady || _characteristicsByUuid.Count == 0)
        {
            Log("AUTH: skipped — GATT handles not ready (need rediscovery after reconnect).");
            return;
        }

        if (DateTimeOffset.Now < _nextAuthAttempt)
        {
            var wait = (_nextAuthAttempt - DateTimeOffset.Now).TotalSeconds;
            Log($"AUTH: skipped — backoff {wait:F0}s remaining.");
            return;
        }

        _primingInProgress = true;
        _primingCts?.Cancel();
        _primingCts?.Dispose();
        _primingCts = new CancellationTokenSource();
        var ct = _primingCts.Token;
        try
        {
            await RunPrimingSequenceCoreAsync(ct);
        }
        catch (OperationCanceledException)
        {
            Log("AUTH: aborted (link dropped mid-sequence).");
        }
        finally
        {
            _primingInProgress = false;
        }
    }

    private async Task RunPrimingSequenceCoreAsync(CancellationToken ct)
    {
        if (!_characteristicsByUuid.TryGetValue(Uuid_F000, out var f000) ||
            !_characteristicsByUuid.TryGetValue(Uuid_F005, out var f005) ||
            !_characteristicsByUuid.TryGetValue(Uuid_F004, out var f004) ||
            !_characteristicsByUuid.TryGetValue(Uuid_F012, out var f012) ||
            !_characteristicsByUuid.TryGetValue(Uuid_FFFF, out var ffff) ||
            !_characteristicsByUuid.TryGetValue(Uuid_FFFE, out var fffe))
        {
            Log("AUTH: missing f000/f004/f005/f012/ffff/fffe - cannot authenticate.");
            return;
        }

        EnsureKnownLocalKeyLoaded();
        if (_localKey is null)
        {
            Log("AUTH: no localKey available - cannot complete local CRAM / data plane.");
            return;
        }

        var masterUuid = ResolveMasterUuid();
        if (masterUuid is null)
        {
            Log("AUTH: could not resolve IoTS masterUUID from JM1 service UUID.");
            return;
        }

        try
        {
            await RunCloudThenLocalPrimingAsync(f000, f004, f005, f012, ffff, fffe, masterUuid, ct);
            if (!_primingSucceeded)
                NoteAuthFailure("incomplete");
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            Log($"AUTH: failed ({FormatException(ex)})");
            NoteAuthFailure(FormatException(ex));
        }
    }

    private async Task RunCloudThenLocalPrimingAsync(
        GattCharacteristicInfo f000,
        GattCharacteristicInfo f004,
        GattCharacteristicInfo f005,
        GattCharacteristicInfo f012,
        GattCharacteristicInfo ffff,
        GattCharacteristicInfo fffe,
        string masterUuid,
        CancellationToken ct)
    {
        // If a previous attempt got ATT 0x03, do NOT flush-and-continue on this same
        // connection (that was tested: f010 writes ok, then f005 still ATT 0x03). Phone
        // recovery is stopCommunication → disconnect → wait → full reconnect, which
        // PurgeAndRecover / quiet-reconnect already own. Just clear the flag.
        if (_needSessionFlush)
        {
            _needSessionFlush = false;
            Log("AUTH: prior ATT 0x03 noted — continuing only after a fresh link (no in-place f010 flush).");
        }

        // --- 1) Cloud CRAM (before selectKey) ---
        ct.ThrowIfCancellationRequested();
        await _connection.WriteAsync(f000, PrimingProtocolConstant, forceWriteWithoutResponse: true);
        Log($"AUTH: f000 = {ToHex(PrimingProtocolConstant)}");
        await Task.Delay(40, ct);

        var deviceChallenge = await _connection.ReadAsync(f004);
        if (deviceChallenge.Length != 16)
        {
            Log($"AUTH: f004 challenge length {deviceChallenge.Length}, expected 16.");
            return;
        }
        Log($"AUTH: f004 challenge = {ToHex(deviceChallenge)}");

        Log($"AUTH: IoTS getChallenge masterUUID={masterUuid}");
        var cloud = await _iotsCram.GetChallengeAsync(masterUuid, deviceChallenge, ct);
        Log($"AUTH: serverResponse  = {ToHex(cloud.ServerResponse)}");
        Log($"AUTH: serverChallenge = {ToHex(cloud.ServerChallenge)}");

        ct.ThrowIfCancellationRequested();
        if (!_connection.IsConnected || !_gattReady)
            throw new OperationCanceledException("Link dropped during IoTS wait");

        await _connection.WriteAsync(f005, cloud.ServerResponse);
        Log("AUTH: wrote cloud serverResponse → f005");
        await _connection.WriteAsync(f004, cloud.ServerChallenge);
        Log("AUTH: wrote cloud serverChallenge → f004");

        var deviceResponse = await _connection.ReadAsync(f005);
        Log($"AUTH: f005 deviceResponse = {ToHex(deviceResponse)}");
        await _iotsCram.VerifyResponseAsync(masterUuid, cloud.ServerChallenge, deviceResponse, ct);
        Log("AUTH: IoTS verifyResponse OK");

        // --- 2) Bring-up ---
        try
        {
            await _connection.SubscribeAsync(ffff);
            Log("AUTH: CCCD ffff subscribed");
        }
        catch (Exception ex)
        {
            Log($"AUTH: CCCD ffff failed ({FormatException(ex)}) - continuing");
        }

        await _connection.WriteAsync(fffe, [0x80], forceWriteWithoutResponse: true);
        Log("AUTH: fffe = 80");
        await _connection.WriteAsync(f000, PrimingProtocolConstant, forceWriteWithoutResponse: true);
        Log("AUTH: f000 again");
        await _connection.WriteAsync(f012, [0x00, 0x01]);
        Log("AUTH: f012 = 0001 (selectKey localKeyId=1)");

        if (!await CompleteLocalAesCramAsync(f000, f004, f005))
            return;

        await FinishDataPlaneAsync();
    }

    private async Task<bool> CompleteLocalAesCramAsync(
        GattCharacteristicInfo f000,
        GattCharacteristicInfo f004,
        GattCharacteristicInfo f005)
    {
        await _connection.WriteAsync(f000, PrimingProtocolConstant, forceWriteWithoutResponse: true);
        await Task.Delay(50);
        var localChallenge = await _connection.ReadAsync(f004);
        if (localChallenge.Length != 16)
        {
            Log($"AUTH: local CRAM f004 length {localChallenge.Length}, expected 16.");
            return false;
        }
        var challengeCtr = GermGuardianCrypto.ReadUInt32BE(localChallenge, 0x0C);
        // Must use the challenge counter exactly — the device rejects (EE 06) if we invent a
        // higher "floor". After power-cycle the challenge is often well below 0xF0000000.
        var sendCtr = challengeCtr;
        Log($"AUTH: local challenge = {ToHex(localChallenge)} sendCtr=0x{sendCtr:X8}");

        var localResponse = GermGuardianCrypto.EncryptEcbBlock(_localKey!, localChallenge);
        var serverChallengeLocal = new byte[16];
        RandomNumberGenerator.Fill(serverChallengeLocal);
        while (serverChallengeLocal.AsSpan().SequenceEqual(localChallenge))
            RandomNumberGenerator.Fill(serverChallengeLocal);
        var recvCtr = GermGuardianCrypto.ReadUInt32BE(serverChallengeLocal, 0x0C);
        Log($"AUTH: localAES f005 = {ToHex(localResponse)}");
        Log($"AUTH: random  f004 = {ToHex(serverChallengeLocal)} recvCtr=0x{recvCtr:X8}");

        var wr = await _connection.TryWriteAsync(f005, localResponse, forceWriteWithoutResponse: false);
        if (!wr.Ok)
        {
            Log($"AUTH: localAES f005 failed ({wr.Detail})");
            return false;
        }
        await _connection.WriteAsync(f004, serverChallengeLocal);
        var verifyLocal = await _connection.ReadAsync(f005);
        var expected = GermGuardianCrypto.EncryptEcbBlock(_localKey!, serverChallengeLocal);
        if (!verifyLocal.AsSpan().SequenceEqual(expected))
        {
            Log($"AUTH: local CRAM verify mismatch got={ToHex(verifyLocal)} expected={ToHex(expected)}");
            return false;
        }
        Log("AUTH: localKey CRAM verified");

        _counter = sendCtr;
        return true;
    }

    private async Task FinishDataPlaneAsync()
    {
        _dataCharacteristicUuid = Uuid_00000012;
        _pairingConfirmed = true;
        if (_characteristicsByUuid.TryGetValue(Uuid_00000010, out var c10))
        {
            await _connection.SubscribeAsync(c10);
            Log("AUTH: CCCD 00000010 subscribed");
        }
        if (_characteristicsByUuid.TryGetValue(Uuid_00000013, out var c13))
        {
            try
            {
                await _connection.SubscribeAsync(c13);
                Log("AUTH: CCCD 00000013 subscribed");
            }
            catch (Exception ex)
            {
                Log($"AUTH: CCCD 00000013 failed ({FormatException(ex)})");
            }
        }

        _primingSucceeded = true;
        _authFailStreak = 0;
        _consecutiveCommandFailures = 0;
        _consecutiveStatusFailures = 0;
        _pauseStatusPoll = false;
        _gattReady = true;
        _connection.SetMaintainConnection(true);
        ControlAvailabilityChanged?.Invoke();
        Log($"AUTH: full sequence succeeded. Counter seeded to 0x{_counter:X8}.");
        // Get Status is owned by RefreshServicesAsync after priming returns — do not fire
        // a second concurrent Get Status from here (that raced and confused the RX queue).
    }

    private int _authFailStreak;
    private int _consecutiveCommandFailures;
    private int _consecutiveStatusFailures;
    private const int MaxStatusFailuresBeforeRecover = 6;
    private bool _needSessionFlush;
    private bool _pauseStatusPoll;
    private bool _recoverInProgress;
    private DateTimeOffset _nextAuthAttempt = DateTimeOffset.MinValue;
    private CancellationTokenSource? _primingCts;
    /// <summary>False after disconnect until RefreshServicesAsync repopulates live handles.</summary>
    private bool _gattReady;
    private bool _scheduledReconnectPending;

    /// <summary>
    /// Phone-app equivalent of stopCommunication + startCommunication: drop the ACL,
    /// wipe local RX/TX / chunk / waiter state, wait for the MCU session to die, then
    /// reconnect and run a fresh CRAM. Clears a wedged data-plane without unplugging.
    /// </summary>
    public async Task PurgeAndRecoverAsync(string reason)
    {
        if (_recoverInProgress)
        {
            Log("RECOVER: already in progress — ignored.");
            return;
        }
        _recoverInProgress = true;
        ControlAvailabilityChanged?.Invoke();
        try
        {
            Log($"RECOVER: {reason}");
            Log("RECOVER: purging link + RX chunks + waiters, then fresh auth (no power-cycle).");
            DashboardCommandBusy = false;
            BusyChanged?.Invoke(false);
            DashboardEmptyRequested?.Invoke();

            try { _primingCts?.Cancel(); } catch { /* ignore */ }
            _responseWaiter?.TrySetResult(CommandResult.Timeout);
            _responseWaiter = null;
            _ackWaiter?.TrySetResult(false);
            _ackWaiter = null;
            _responseChunks.Clear();
            _primingSucceeded = false;
            _gattReady = false;
            _pairingConfirmed = false;
            _chunkSequence = 1;
            _consecutiveCommandFailures = 0;
            _consecutiveStatusFailures = 0;
            _pauseStatusPoll = false;
            _authFailStreak = 0;
            _nextAuthAttempt = DateTimeOffset.MinValue;
            _scheduledReconnectPending = false;
            _keepAliveTimer.Stop();

            // Best-effort: ACK any pending device TX before we tear the link down.
            if (_connection.IsConnected &&
                _characteristicsByUuid.TryGetValue(Uuid_00000011, out var ackChar))
            {
                try
                {
                    for (var i = 0; i < 3; i++)
                    {
                        await _connection.TryWriteAsync(ackChar, [0x00], forceWriteWithoutResponse: true);
                        await Task.Delay(40);
                    }
                    Log("RECOVER: flushed 00000011 ACKs.");
                }
                catch (Exception ex)
                {
                    Log($"RECOVER: ACK flush skipped ({FormatException(ex)})");
                }
            }

            // Software session flush — phone stopCommunication is f010=00 only, then disconnect.
            await TryFlushDeviceSessionAsync();

            var addr = _connectedAddress;
            try
            {
                _connection.SetMaintainConnection(false);
            }
            catch { /* ignore */ }
            _characteristicsByUuid.Clear();

            // Phone awaits BLE cancel for up to 5s after f010=00, then waits ~1s before
            // startCommunication again. We Dispose to force the link down, then wait long
            // enough that re-CRAM doesn't hit ATT 0x03 on a half-dead MCU session.
            try { _connection.Dispose(); } catch { /* ignore */ }
            ConnectionStatusTextChanged?.Invoke("Recovering…");

            Log("RECOVER: waiting 5s for device session teardown, then 1s settle…");
            await Task.Delay(5000);
            await Task.Delay(1000);

            if (addr is { } address)
            {
                Log("RECOVER: reconnecting + full CRAM…");
                await ConnectToAddressAsync(address, resetAuthBackoff: true);
            }
            else
            {
                Log("RECOVER: no saved address — start scan and Connect.");
                ConnectionStatusTextChanged?.Invoke("Disconnected — scan to reconnect");
                RescanRequested?.Invoke();
            }
        }
        catch (Exception ex)
        {
            Log($"RECOVER: failed ({FormatException(ex)})");
        }
        finally
        {
            _recoverInProgress = false;
            ControlAvailabilityChanged?.Invoke();
        }
    }

    /// <summary>
    /// Phone SDK stopCommunication: Write Without Response <c>f010 = 00</c>, then the
    /// connection is expected to drop. Do NOT also send 0x80 here — that is
    /// resetConnectionWithoutDisconnecting (key-switch only). Chaining 80→00 and continuing
    /// CRAM on the same GATT session was tested and still got ATT 0x03.
    /// </summary>
    private async Task TryFlushDeviceSessionAsync()
    {
        if (!_connection.IsConnected)
            return;
        if (!_characteristicsByUuid.TryGetValue(Uuid_F010, out var f010))
        {
            Log("FLUSH: f010 (disconnect-command) not found — skipping stopCommunication.");
            return;
        }
        try
        {
            var r = await _connection.TryWriteAsync(f010, [0x00], forceWriteWithoutResponse: true);
            Log($"FLUSH: f010 = 00 (stopCommunication) -> {(r.Ok ? "ok" : $"fail: {r.Detail}")}");
            await Task.Delay(500);
        }
        catch (Exception ex)
        {
            Log($"FLUSH: f010 write skipped ({FormatException(ex)})");
        }
    }

    private void NoteAuthFailure(string? detail = null)
    {
        _authFailStreak++;
        var att03 = detail is not null && detail.Contains("ATT=0x03", StringComparison.OrdinalIgnoreCase);
        // ATT 0x03 after cloud getChallenge means the purifier rejected the CRAM write —
        // usually a wedged challenge state from reconnect thrashing. Back off hard, and mark
        // that the next auth attempt should first send the f010 software flush.
        if (att03)
            _needSessionFlush = true;
        var delaySec = att03
            ? Math.Min(60, 20 + _authFailStreak * 10)
            : Math.Min(45, 5 + _authFailStreak * 5);
        _nextAuthAttempt = DateTimeOffset.Now.AddSeconds(delaySec);
        Log($"AUTH: backing off {delaySec}s before next attempt (fail#{_authFailStreak}). Phone BT should be OFF.");

        // Surface this on the dashboard — otherwise it just looks "stuck" with NO DATA
        // while the purifier itself is powered on and happily running.
        BusyChanged?.Invoke(false);
        ControlsEnabledChanged?.Invoke(false);
        BannerChanged?.Invoke(att03 ? "AUTH FAIL" : "AUTH…", "off");
        NoteChanged?.Invoke(att03
            ? $"Device rejected login (ATT 0x03). Auto-retry after disconnect in {delaySec}s… only unplug as a last resort."
            : $"Auth failed — retrying in {delaySec}s. Phone Bluetooth should be OFF.");

        if (att03 || _authFailStreak >= 2)
        {
            Log("AUTH: pausing MaintainConnection — stop hammering CRAM. If auth keeps failing, UNPLUG the purifier for 10s, then click Connect once.");
            _connection.SetMaintainConnection(false);
            ScheduleQuietReconnect(delaySec);
        }
    }

    private async void ScheduleQuietReconnect(int delaySec)
    {
        if (_scheduledReconnectPending || _connectedAddress is not { } address)
            return;
        if (_suppressAutoAuth)
            return;
        _scheduledReconnectPending = true;
        try
        {
            await Task.Delay(TimeSpan.FromSeconds(delaySec));
            if (_primingSucceeded)
                return;
            Log("AUTH: quiet reconnect — one rediscovery + auth attempt.");
            _connection.SetMaintainConnection(true);
            if (!_connection.IsConnected)
            {
                await ConnectToAddressAsync(address, resetAuthBackoff: false);
            }
            else if (!_gattReady)
            {
                await RefreshServicesAsync(runPrimingAndAuto: true);
            }
            else if (DateTimeOffset.Now >= _nextAuthAttempt)
            {
                await RunPrimingSequenceAsync();
            }
        }
        catch (Exception ex)
        {
            Log($"AUTH: quiet reconnect failed ({FormatException(ex)})");
        }
        finally
        {
            _scheduledReconnectPending = false;
        }
    }

    /// <summary>Injected via <see cref="SetKnownMasterUuid"/>, e.g. from a persisted, previously
    /// -proven-correct value - checked before ever trying to derive one live.</summary>
    private string? _knownMasterUuid;

    /// <summary>
    /// IoTS masterUUID = advertised JM1 service UUID with hyphens stripped (lowercase).
    /// Example: 00000000-24f6-4000-a000-000000000000 → 0000000024f64000a000000000000000.
    ///
    /// A single physical device can expose BOTH a device-unique GATT service (UUID starting
    /// "00000000-...", the correct source) and a generic template service (starting
    /// "00000001-...", present on every unit and NOT a valid masterUUID) that also happens to
    /// match the JM1 service pattern. Windows' GATT service cache doesn't reliably return both
    /// on every connection, so falling back to live discovery can silently resolve the wrong
    /// (generic) one - confirmed live: the cloud's getChallenge rejects it outright with HTTP
    /// 400, which is a much harder failure to diagnose than a clean "not resolved yet". So a
    /// generic-template GATT resolution is now discarded rather than returned - a doomed cloud
    /// round-trip is worse than deferring to the reliable source (the live BLE advertisement,
    /// see MainForm's AdvertisedServiceUuid / SetKnownMasterUuid) on a later attempt. Only a
    /// device-unique resolution is trusted enough to report via <see cref="MasterUuidResolved"/>
    /// for the host to persist.
    /// </summary>
    private string? ResolveMasterUuid()
    {
        if (_knownMasterUuid is { Length: > 0 } known)
        {
            return known;
        }
        if (KnownDeviceMasterUuids.TryGetValue(Jm1Id, out var devDefault))
        {
            return devDefault;
        }
        if (_jm1ServiceUuid is { } svc)
        {
            var resolved = svc.ToString("N").ToLowerInvariant();
            if (resolved.StartsWith("00000000", StringComparison.Ordinal))
            {
                _knownMasterUuid = resolved;
                MasterUuidResolved?.Invoke(resolved);
                return resolved;
            }
        }
        return null;
    }

    /// <summary>Optional dev-only shortcut: pre-seed a specific JM1 ID's masterUUID here to
    /// skip live-scan resolution during local testing. Intentionally empty in the public
    /// source - real devices resolve this fine from the live-advertised JM1 service UUID
    /// (the fallback below) without needing an entry here at all.</summary>
    private static readonly Dictionary<string, string> KnownDeviceMasterUuids = new();

    private void EnsureKnownLocalKeyLoaded()
    {
        if (_localKey is not null) return;
        if (KnownDeviceKeys.TryGetValue(Jm1Id, out var b64))
        {
            _localKey = Convert.FromBase64String(b64);
            LocalKeyLoaded?.Invoke(b64);
            Log($"AUTH: loaded known localKey for {Jm1Id}");
        }
    }

    /// <summary>
    /// Set once RunPrimingSequenceAsync completes authenticated bring-up. The keepalive
    /// retries the full sequence until this is true, then only re-writes f000.
    /// </summary>
    private bool _primingSucceeded;

    /// <summary>Ensures <see cref="RunF005WorkaroundProbesAsync"/> runs at most once per session.</summary>
    private bool _f005WorkaroundProbesDone;

    /// <summary>Ensures <see cref="RunSecurityTriggerProbeAsync"/> runs at most once per session.</summary>
    private bool _securityTriggerProbeDone;

    /// <summary>
    /// When true, skip SEC-TRIGGER/f005 workaround thrash so the final WinRT A/B (system
    /// PairAsync + attribute inventory) can produce a clean log.
    /// </summary>
    private bool _suppressNoisySecurityProbes;

    /// <summary>
    /// Final WinRT A/B state: NotStarted → inventory + system PairAsync(EncAndAuth) →
    /// reconnect → inventory → Done. One shot per process.
    /// </summary>
    private enum WinrtAbPhase { NotStarted, AwaitingReconnect, Done }
    private WinrtAbPhase _winrtAbPhase = WinrtAbPhase.NotStarted;

    /// <summary>
    /// Pinpoint inventory: which exact GATT op yields ATT 0x03 (char value vs CCCD vs
    /// descriptor), vs Success / other codes. Kept short so the ~2–3s link window can
    /// still reach system PairAsync afterward.
    /// </summary>
    private async Task RunAttributePermissionInventoryAsync(string phaseLabel)
    {
        Log($"ATT-INV[{phaseLabel}]: pairing snapshot: {_connection.FormatPairingSnapshot()}");
        if (!_connection.IsConnected)
        {
            Log($"ATT-INV[{phaseLabel}]: not connected — abort.");
            return;
        }

        foreach (var uuid in new[] { Uuid_F000, Uuid_F005, Uuid_F004 })
        {
            if (!_connection.IsConnected)
            {
                Log($"ATT-INV[{phaseLabel}]: link dropped mid-inventory.");
                return;
            }

            if (!_characteristicsByUuid.TryGetValue(uuid, out var info))
            {
                Log($"ATT-INV[{phaseLabel}]: {ShortUuid(uuid)} NOT PRESENT");
                continue;
            }

            Log($"ATT-INV[{phaseLabel}]: {ShortUuid(uuid)} props={info.Properties}");

            try
            {
                if (info.CanRead)
                {
                    var r = await _connection.TryReadAsync(info);
                    Log($"ATT-INV[{phaseLabel}]:   READ value -> {ClassifyAtt(r.Detail)} | {r.Detail}");
                }

                if (info.Uuid == Uuid_F000)
                {
                    var wor = await _connection.TryWriteAsync(info, PrimingProtocolConstant, forceWriteWithoutResponse: true);
                    Log($"ATT-INV[{phaseLabel}]:   WRITE WoR (priming const) -> {ClassifyAtt(wor.Detail)} | {wor.Detail}");
                }
                else if (_localKey is not null &&
                         info.Properties.HasFlag(Windows.Devices.Bluetooth.GenericAttributeProfile.GattCharacteristicProperties.Write))
                {
                    var block = GermGuardianCrypto.BuildCounterSyncBlock(_counter + 30, _localKey);
                    var wwr = await _connection.TryWriteAsync(info, block, forceWriteWithoutResponse: false);
                    Log($"ATT-INV[{phaseLabel}]:   WRITE WwR (counter-sync) -> {ClassifyAtt(wwr.Detail)} | {wwr.Detail}");
                }

                if (info.CanNotify)
                {
                    var cccd = await _connection.TryWriteCccdAsync(info);
                    Log($"ATT-INV[{phaseLabel}]:   CCCD write -> {ClassifyAtt(cccd.Detail)} | {cccd.Detail}");
                }
            }
            catch (Exception ex)
            {
                Log($"ATT-INV[{phaseLabel}]:   {ShortUuid(uuid)} aborted ({FormatException(ex)})");
                if (!_connection.IsConnected) return;
            }
        }

        // One representative data-channel CCCD (00000012) — not a full notify sweep.
        if (_connection.IsConnected &&
            _characteristicsByUuid.TryGetValue(Guid.Parse("00000012-24f6-4000-a000-000000000000"), out var data12) &&
            data12.CanNotify)
        {
            try
            {
                var cccd = await _connection.TryWriteCccdAsync(data12);
                Log($"ATT-INV[{phaseLabel}]: CCCD 0012 -> {ClassifyAtt(cccd.Detail)} | {cccd.Detail}");
            }
            catch (Exception ex)
            {
                Log($"ATT-INV[{phaseLabel}]: CCCD 0012 aborted ({FormatException(ex)})");
            }
        }

        Log($"ATT-INV[{phaseLabel}]: done. Look for ATT=0x03 on CHAR-VALUE vs CCCD rows.");
    }

    private static string ClassifyAtt(string detail)
    {
        if (detail.Contains("ATT=0x03", StringComparison.OrdinalIgnoreCase) ||
            detail.Contains("0x80650003", StringComparison.OrdinalIgnoreCase))
            return "WRITE_NOT_PERMITTED(0x03)";
        if (detail.Contains("ATT=0x0F", StringComparison.OrdinalIgnoreCase) ||
            detail.Contains("0x8065000F", StringComparison.OrdinalIgnoreCase))
            return "INSUFFICIENT_ENCRYPTION(0x0F)";
        if (detail.Contains("ATT=0x05", StringComparison.OrdinalIgnoreCase) ||
            detail.Contains("0x80650005", StringComparison.OrdinalIgnoreCase))
            return "INSUFFICIENT_AUTHENTICATION(0x05)";
        if (detail.Contains("ATT=0x02", StringComparison.OrdinalIgnoreCase) ||
            detail.Contains("0x80650002", StringComparison.OrdinalIgnoreCase))
            return "READ_NOT_PERMITTED(0x02)";
        if (detail.Contains("Success", StringComparison.OrdinalIgnoreCase) ||
            detail.StartsWith("Write", StringComparison.OrdinalIgnoreCase) ||
            detail.StartsWith("CCCD=", StringComparison.OrdinalIgnoreCase))
            return "OK";
        return "OTHER";
    }

    private static string ShortUuid(Guid uuid)
    {
        var s = uuid.ToString();
        // Collapse 0000xxxx-0000-1000-8000-00805f9b34fb and our 0000xxxx-24f6-... forms
        if (s.StartsWith("0000", StringComparison.OrdinalIgnoreCase) && s.Length >= 8)
        {
            return s[4..8];
        }
        return s;
    }

    /// <summary>
    /// One remaining WinRT-central A/B: system PairAsync(EncryptionAndAuthentication),
    /// dispose/reconnect, retry the same writes. If ProtectionLevelUsed stays None and
    /// f005 still returns 0x03, stop chasing WinRT.
    /// </summary>
    private async Task RunWinrtSystemPairAbAsync(ulong address)
    {
        Log("WINRT-AB: === START system PairAsync(EncryptionAndAuthentication) A/B ===");
        Log("WINRT-AB: (Approve any Windows pairing consent UI if it appears.)");
        _suppressNoisySecurityProbes = true;
        _keepAliveTimer.Stop();

        var reachedReconnect = false;
        try
        {
            // Pair FIRST while the ACL is fresh — inventory after would race the ~2.5s drop.
            // A short pre-check of f005 alone is enough to pin the failing op before the pair.
            if (_characteristicsByUuid.TryGetValue(Uuid_F005, out var f005Pre) && _localKey is not null)
            {
                var blockPre = GermGuardianCrypto.BuildCounterSyncBlock(_counter + 29, _localKey);
                var pre = await _connection.TryWriteAsync(f005Pre, blockPre, forceWriteWithoutResponse: false);
                Log($"WINRT-AB: pre-pair f005 WwR -> {ClassifyAtt(pre.Detail)} | {pre.Detail}");
            }

            if (!_connection.IsConnected)
            {
                Log("WINRT-AB: link dropped before system PairAsync — reconnecting once to pair...");
                await _connection.ConnectAsync(address);
                await RefreshServicesAsync(runPrimingAndAuto: false);
            }

            EncryptedBondResult bond;
            try
            {
                bond = await _connection.TrySystemPairAsync(
                    DevicePairingProtectionLevel.EncryptionAndAuthentication,
                    forceUnpair: true);
            }
            catch (Exception ex)
            {
                Log($"WINRT-AB: TrySystemPairAsync threw ({FormatException(ex)})");
                Log("WINRT-AB: VERDICT = WinRT system pairing unavailable/failed — stop chasing WinRT; use dongle/HCI central.");
                return;
            }

            Log($"WINRT-AB: pair result Succeeded={bond.Succeeded} ProtectionLevel={bond.ProtectionLevel} " +
                      $"Status={bond.Status} NeedsReconnect={bond.NeedsReconnect}");
            Log($"WINRT-AB: post-pair snapshot: {_connection.FormatPairingSnapshot()}");

            if (!bond.Succeeded)
            {
                Log("WINRT-AB: VERDICT = system PairAsync did not pair — stop chasing WinRT.");
                return;
            }

            if (bond.ProtectionLevel is DevicePairingProtectionLevel.None or DevicePairingProtectionLevel.Default)
            {
                Log("WINRT-AB: ProtectionLevelUsed effectively absent/None after requesting EncryptionAndAuthentication.");
            }

            Log("WINRT-AB: disposing + reconnecting so the new bond can attach to a fresh ACL...");
            _winrtAbPhase = WinrtAbPhase.AwaitingReconnect;
            reachedReconnect = true;
            await ConnectToAddressAsync(address);
            // ConnectToAddressAsync continues the A/B when phase is AwaitingReconnect.
        }
        catch (Exception ex)
        {
            Log($"WINRT-AB: aborted ({FormatException(ex)})");
            Log("WINRT-AB: VERDICT = FAIL — A/B did not complete cleanly. Treat as WinRT still blocked; prefer dongle/HCI.");
        }
        finally
        {
            if (!reachedReconnect && _winrtAbPhase != WinrtAbPhase.Done)
            {
                _winrtAbPhase = WinrtAbPhase.Done;
                _suppressNoisySecurityProbes = false;
                Log("WINRT-AB: === END (no reconnect leg) ===");
            }
        }
    }

    private async Task FinishWinrtSystemPairAbAsync()
    {
        var f005Ok = false;
        try
        {
            Log($"WINRT-AB: post-reconnect snapshot: {_connection.FormatPairingSnapshot()}");
            await RunAttributePermissionInventoryAsync("post-system-pair");

            if (_characteristicsByUuid.TryGetValue(Uuid_F005, out var f005) && _localKey is not null)
            {
                if (_characteristicsByUuid.TryGetValue(Uuid_F000, out var f000))
                {
                    await _connection.TryWriteAsync(f000, PrimingProtocolConstant, forceWriteWithoutResponse: true);
                    await Task.Delay(375);
                }
                var block = GermGuardianCrypto.BuildCounterSyncBlock(_counter + 40, _localKey);
                var retry = await _connection.TryWriteAsync(f005, block, forceWriteWithoutResponse: false);
                f005Ok = retry.Ok;
                Log($"WINRT-AB: f005 WriteWithResponse after system pair+reconnect -> {ClassifyAtt(retry.Detail)} | {retry.Detail}");
            }

            var snap = _connection.FormatPairingSnapshot();
            string verdict;
            if (f005Ok)
            {
                verdict = "WINRT-AB: VERDICT = SUCCESS — system PairAsync unlocked f005. Keep this path.";
            }
            else if (snap.Contains("ProtectionLevel=None", StringComparison.Ordinal) ||
                     snap.Contains("ProtectionLevel=Default", StringComparison.Ordinal))
            {
                verdict = "WINRT-AB: VERDICT = FAIL — ProtectionLevel still None/Default and f005 still 0x03. " +
                          "Inbox WinRT cannot start LE encryption on this device; skipping further WinRT thrash.";
            }
            else
            {
                verdict = $"WINRT-AB: VERDICT = FAIL — f005 still blocked after system pair ({snap}). " +
                          "Skipping further WinRT thrash.";
            }

            Log(verdict);

            if (!f005Ok)
            {
                // WinRT path is closed — don't thrash SEC-TRIGGER / f005 probes afterward
                // (they only destabilize the link and previously crashed the UI via OCE).
                _securityTriggerProbeDone = true;
                _f005WorkaroundProbesDone = true;
                _suppressNoisySecurityProbes = true;
            }
        }
        finally
        {
            _winrtAbPhase = WinrtAbPhase.Done;
            if (f005Ok)
            {
                _suppressNoisySecurityProbes = false;
            }
            Log("WINRT-AB: === END ===");
        }
    }

    /// <summary>
    /// Long-shot: walk every discovered characteristic and attempt Read and/or
    /// Write-with-response. If any returns ATT 0x0F (Insufficient Encryption) or 0x05
    /// (Insufficient Authentication), Windows may start LE encryption on this ACL -
    /// after which a retry of f005 WriteWithResponse might succeed. One-shot; logs only.
    /// </summary>
    private async Task RunSecurityTriggerProbeAsync(
        GattCharacteristicInfo f000, GattCharacteristicInfo f005, GattCharacteristicInfo f004)
    {
        if (_suppressNoisySecurityProbes)
        {
            Log("SEC-TRIGGER: skipped (WinRT A/B / quiet mode).");
            return;
        }
        if (_securityTriggerProbeDone || !_connection.IsConnected) return;
        _securityTriggerProbeDone = true;
        _securityTriggerProbeInProgress = true;
        try
        {
        Log("SEC-TRIGGER: sweeping all GATT characteristics for ATT 0x0F/0x05 " +
                  "(Insufficient Encryption/Authentication) to try to provoke Windows link encryption...");

        var encryptionHints = new List<string>();
        var targets = _characteristicsByUuid.Values
            .OrderBy(c => c.ServiceUuid.ToString())
            .ThenBy(c => c.Uuid.ToString())
            .ToList();

        // Phase 1: READs only (least likely to drop the link)
        foreach (var info in targets)
        {
            if (!_connection.IsConnected)
            {
                Log("SEC-TRIGGER: link dropped during READ phase - will retry once later.");
                _securityTriggerProbeDone = false;
                return;
            }
            if (!info.CanRead) continue;
            var read = await _connection.TryReadAsync(info);
            Log($"SEC-TRIGGER: READ {ShortUuid(info.Uuid)} -> {read.Detail}" +
                      (read.Ok && read.Value is { Length: > 0 } ? $" ({read.Value.Length} B)" : ""));
            NoteSecurityError(encryptionHints, "READ", info.Uuid, read.Detail);
            await Task.Delay(50);
        }

        // Phase 2: WriteWithResponse only (errors include ATT codes; skip WoR)
        foreach (var info in targets)
        {
            if (!_connection.IsConnected)
            {
                Log("SEC-TRIGGER: link dropped during WRITE phase - will retry once later.");
                _securityTriggerProbeDone = false;
                return;
            }
            if (info.Uuid == Uuid_F000) continue;
            if (!info.Properties.HasFlag(Windows.Devices.Bluetooth.GenericAttributeProfile.GattCharacteristicProperties.Write))
                continue;

            byte[] payload = info.Uuid == Uuid_F005 || info.Uuid == Uuid_F004
                ? (_localKey is not null
                    ? GermGuardianCrypto.BuildCounterSyncBlock(_counter + 10, _localKey)
                    : new byte[16])
                : [0x00];

            var wr = await _connection.TryWriteAsync(info, payload, forceWriteWithoutResponse: false);
            Log($"SEC-TRIGGER: WRITE {ShortUuid(info.Uuid)} -> {wr.Detail}");
            NoteSecurityError(encryptionHints, "WRITE", info.Uuid, wr.Detail);
            await Task.Delay(80);
        }

        // Phase 3: CCCD last — these often return 0x03 and can destabilize the link
        foreach (var info in targets.Where(t => t.CanNotify))
        {
            if (!_connection.IsConnected)
            {
                Log("SEC-TRIGGER: link dropped during CCCD phase - keeping READ/WRITE results.");
                break;
            }
            try
            {
                await _connection.SubscribeAsync(info);
                Log($"SEC-TRIGGER: CCCD {ShortUuid(info.Uuid)} -> Success");
            }
            catch (Exception ex)
            {
                var detail = FormatException(ex);
                Log($"SEC-TRIGGER: CCCD {ShortUuid(info.Uuid)} -> {detail}");
                NoteSecurityError(encryptionHints, "CCCD", info.Uuid, detail);
            }
            await Task.Delay(80);
        }

        if (encryptionHints.Count == 0)
        {
            Log("SEC-TRIGGER: no ATT 0x0F/0x05 seen anywhere. Windows has nothing to latch onto for " +
                      "on-demand encryption - this trick didn't fire.");
            await RunF005WorkaroundProbesAsync(f000, f005, f004);
            return;
        }

        Log($"SEC-TRIGGER: *** got {encryptionHints.Count} security error(s) - Windows may encrypt now ***");
        foreach (var h in encryptionHints)
        {
            Log($"SEC-TRIGGER:   {h}");
        }

        Log("SEC-TRIGGER: waiting 1.5s for possible LE Start Encryption, then retrying f005 WriteWithResponse...");
        await Task.Delay(1500);

        if (!_connection.IsConnected || _localKey is null)
        {
            Log("SEC-TRIGGER: cannot retry f005 (disconnected or no key).");
            return;
        }

        try
        {
            await _connection.WriteAsync(f000, PrimingProtocolConstant, forceWriteWithoutResponse: true);
            await Task.Delay(375);
            var block5 = GermGuardianCrypto.BuildCounterSyncBlock(_counter + 20, _localKey);
            var retry = await _connection.TryWriteAsync(f005, block5, forceWriteWithoutResponse: false);
            if (retry.Ok)
            {
                Log($"SEC-TRIGGER: *** f005 WriteWithResponse SUCCEEDED after security trigger ({retry.Detail}) ***");
                var block4 = GermGuardianCrypto.BuildCounterSyncBlock(_counter + 20, _localKey);
                var r4 = await _connection.TryWriteAsync(f004, block4, forceWriteWithoutResponse: false);
                Log($"SEC-TRIGGER: f004 after unlock -> {r4.Detail}");
                if (r4.Ok)
                {
                    _primingSucceeded = true;
                    Log("SEC-TRIGGER: priming unlocked - full sequence ok. Physical commands may work now.");
                }
            }
            else
            {
                Log($"SEC-TRIGGER: f005 still failed after trigger ({retry.Detail}). Trick did not unlock priming.");
            }
        }
        catch (Exception ex)
        {
            Log($"SEC-TRIGGER: f005 retry threw ({FormatException(ex)}).");
        }
        } // end outer sweep try
        finally
        {
            _securityTriggerProbeInProgress = false;
        }
    }

    private static void NoteSecurityError(List<string> sink, string op, Guid uuid, string detail)
    {
        // ATT Insufficient Authentication = 0x05, Insufficient Encryption = 0x0F,
        // Insufficient Authorization = 0x08. WinRT often surfaces these as
        // HRESULT 0x8065000F / 0x80650005 (Bluetooth ATT base 0x80650000 + code).
        if (detail.Contains("ATT=0x0F", StringComparison.OrdinalIgnoreCase) ||
            detail.Contains("ATT=0x05", StringComparison.OrdinalIgnoreCase) ||
            detail.Contains("ATT=0x08", StringComparison.OrdinalIgnoreCase) ||
            detail.Contains("0x8065000F", StringComparison.OrdinalIgnoreCase) ||
            detail.Contains("0x80650005", StringComparison.OrdinalIgnoreCase) ||
            detail.Contains("0x80650008", StringComparison.OrdinalIgnoreCase) ||
            detail.Contains("InsufficientEncryption", StringComparison.OrdinalIgnoreCase) ||
            detail.Contains("InsufficientAuthentication", StringComparison.OrdinalIgnoreCase))
        {
            sink.Add($"{op} {ShortUuid(uuid)}: {detail}");
        }
    }

    /// <summary>
    /// Non-destructive f005 acceptance probes. Leaves the proven priming path unchanged;
    /// only tries alternate ATT write options / order / delays that wouldn't require a
    /// new BLE stack. Any success that unlocks priming is logged loudly so we can wire
    /// it into the real path. Failures just refine the "encryption required" vs
    /// "write-type quirk like f000" theories.
    /// </summary>
    private async Task RunF005WorkaroundProbesAsync(
        GattCharacteristicInfo f000, GattCharacteristicInfo f005, GattCharacteristicInfo f004)
    {
        if (_suppressNoisySecurityProbes)
        {
            Log("PROBE: skipped (WinRT A/B / quiet mode).");
            return;
        }
        if (_f005WorkaroundProbesDone || _localKey is null || !_connection.IsConnected) return;

        Log("PROBE: starting one-shot f005 workaround sweep (does not alter normal priming on failure)...");
        Log($"PROBE: f005 props={f005.Properties}  f004 props={f004.Properties}  f000 props={f000.Properties}");

        var counterBase = _counter;

        async Task<bool> TryAsync(string name, Func<Task<(bool Ok, string Detail)>> action)
        {
            if (!_connection.IsConnected)
            {
                Log($"PROBE: skip '{name}' - not connected");
                return false;
            }
            try
            {
                var (ok, detail) = await action();
                Log(ok
                    ? $"PROBE: SUCCESS '{name}' ({detail})"
                    : $"PROBE: fail '{name}' ({detail})");
                return ok;
            }
            catch (Exception ex)
            {
                Log($"PROBE: fail '{name}' ({FormatException(ex)})");
                return false;
            }
        }

        async Task EnsureF000Async()
        {
            await _connection.WriteAsync(f000, PrimingProtocolConstant, forceWriteWithoutResponse: true);
        }

        // Writes FIRST - reads of f005/f004 previously dropped the link before any write
        // probe ran. If a write probe succeeds we can stop early.
        try
        {
            var block5 = GermGuardianCrypto.BuildCounterSyncBlock(counterBase + 1, _localKey);

            // Same bytes, WriteWithoutResponse - mirrors the f000 quirk
            await EnsureF000Async();
            await Task.Delay(100);
            if (await TryAsync("f005 WriteWithoutResponse",
                    () => _connection.TryWriteAsync(f005, block5, forceWriteWithoutResponse: true)))
            {
                // Write Command has no ATT response - Windows "Success" only means the stack
                // queued the PDU, not that the device accepted it (same trap as data-channel
                // trials). Do NOT mark priming succeeded; still try WriteWithResponse proofs.
                Log("PROBE: f005 WriteWithoutResponse returned Success (UNRELIABLE - no ATT ack). Continuing sweep.");
            }

            // Baseline WriteWithResponse with fresh block
            block5 = GermGuardianCrypto.BuildCounterSyncBlock(counterBase + 2, _localKey);
            await EnsureF000Async();
            await Task.Delay(375);
            await TryAsync("f005 WriteWithResponse (baseline)",
                () => _connection.TryWriteAsync(f005, block5, forceWriteWithoutResponse: false));

            // Longer post-f000 delay
            block5 = GermGuardianCrypto.BuildCounterSyncBlock(counterBase + 3, _localKey);
            await EnsureF000Async();
            await Task.Delay(800);
            await TryAsync("f005 WriteWithResponse after 0.8s delay",
                () => _connection.TryWriteAsync(f005, block5, forceWriteWithoutResponse: false));

            // Order swap: f000 -> f004 -> f005
            var block4 = GermGuardianCrypto.BuildCounterSyncBlock(counterBase + 4, _localKey);
            block5 = GermGuardianCrypto.BuildCounterSyncBlock(counterBase + 4, _localKey);
            await EnsureF000Async();
            await Task.Delay(150);
            await TryAsync("f004 WriteWithResponse",
                () => _connection.TryWriteAsync(f004, block4, forceWriteWithoutResponse: false));
            await TryAsync("f004 WriteWithoutResponse",
                () => _connection.TryWriteAsync(f004, block4, forceWriteWithoutResponse: true));
            await TryAsync("f005 after f004 WriteWithResponse",
                () => _connection.TryWriteAsync(f005, block5, forceWriteWithoutResponse: false));
            await TryAsync("f005 after f004 WriteWithoutResponse",
                () => _connection.TryWriteAsync(f005, block5, forceWriteWithoutResponse: true));

            // Value-independence: zeros. If these also get ATT=0x03, supports permission gate
            // (not "bad counter sync value").
            await EnsureF000Async();
            await Task.Delay(100);
            await TryAsync("f005 zeros WriteWithResponse",
                () => _connection.TryWriteAsync(f005, new byte[16], forceWriteWithoutResponse: false));
            await TryAsync("f005 zeros WriteWithoutResponse",
                () => _connection.TryWriteAsync(f005, new byte[16], forceWriteWithoutResponse: true));

            // Quick reads last - also fail with ProtocolError if security-gated
            foreach (var (label, info) in new[] { ("f005", f005), ("f004", f004) })
            {
                if (!_connection.IsConnected) break;
                try
                {
                    var bytes = await _connection.ReadAsync(info);
                    Log($"PROBE: READ {label} OK ({bytes.Length} B): {ToHex(bytes)}");
                }
                catch (Exception ex)
                {
                    Log($"PROBE: READ {label} failed: {FormatException(ex)}");
                }
            }

            Log("PROBE: f005 workaround sweep finished. All-fail with ATT=0x03 rules out " +
                      "value/order/write-type workarounds; points at link-security or firmware-state gate.");
            _f005WorkaroundProbesDone = true;
        }
        catch (Exception ex)
        {
            // Allow one more attempt on a later connected window if the link died mid-sweep.
            Log($"PROBE: sweep aborted ({FormatException(ex)}) - will retry once on a later connected window.");
            _f005WorkaroundProbesDone = false;
        }

        if (!_connection.IsConnected)
        {
            Log("PROBE: link dropped during sweep - will retry once on a later connected window.");
            _f005WorkaroundProbesDone = false;
        }
    }

    // ---- Fully automated candidate trial engine (no manual pinning required) ----

    /// <summary>Ordered by confidence from the binary string-adjacency analysis (see README) -
    /// f011/f012 sit next to "generateLocalKey"/"decryptLocalKey"; f009 next to
    /// "getPairingRequest" is a weaker third guess.</summary>
    private static readonly Guid[] PairingCandidateUuids =
    [
        Guid.Parse("0000f011-24f6-4000-a000-000000000000"),
        Guid.Parse("0000f012-24f6-4000-a000-000000000000"),
        Guid.Parse("0000f009-24f6-4000-a000-000000000000"),
    ];

    /// <summary>00000012/13 sit next to "ZEDataBlockSenderImpl"/"DataBlockSender" (send
    /// channel). The f0xx entries are lower-confidence fallbacks. 00000010/11 deliberately
    /// excluded - confirmed adjacent to a receive-only channel, and empirically rejected real
    /// commands with ATT "Write Not Permitted" in testing.</summary>
    private static readonly Guid[] DataCandidateUuids =
    [
        Guid.Parse("00000012-24f6-4000-a000-000000000000"),
        Guid.Parse("00000013-24f6-4000-a000-000000000000"),
        Guid.Parse("0000f004-24f6-4000-a000-000000000000"),
        Guid.Parse("0000f005-24f6-4000-a000-000000000000"),
        Guid.Parse("0000f007-24f6-4000-a000-000000000000"),
    ];

    /// <summary>
    /// Every Notify-subscribe attempt has failed with the same ATT "Write Not Permitted" that
    /// blocks everything else requiring elevated link security, so there's no push channel to
    /// catch a response on. This tries a plain READ instead - cheaper than a subscription
    /// (single ATT operation, no persistent state) and several JM1-service characteristics
    /// report [Read] capability, so a response might just be sitting there for polling rather
    /// than pushed via notify.
    /// </summary>
    private static readonly Guid[] ResponseReadCandidateUuids =
    [
        Guid.Parse("0000fffd-24f6-4000-a000-000000000000"),
        Guid.Parse("0000ffff-24f6-4000-a000-000000000000"),
        Guid.Parse("0000f004-24f6-4000-a000-000000000000"),
        Guid.Parse("0000f005-24f6-4000-a000-000000000000"),
        Guid.Parse("0000f008-24f6-4000-a000-000000000000"),
        Guid.Parse("0000f011-24f6-4000-a000-000000000000"),
    ];

    /// <summary>
    /// UUIDs from the vendor SDK's custom base (24f6-4000-a000-000000000000) that we have
    /// NOT tried as pairing or data candidates. Found by disassembling the iOS app binary's
    /// +[ZEBleDevice initialize] (builds the full set of known CBUUID constants) - see
    /// README. Deliberately excludes 00000012/13 and the f0xx pairing/data candidates
    /// already covered elsewhere, and excludes 0000f011/f012/f009 (independently confirmed
    /// via BLEConsole to be genuinely ATT-rejected, not a bug in this app).
    /// </summary>
    private static readonly Guid[] HandshakeCandidateUuids =
    [
        Guid.Parse("00000001-24f6-4000-a000-000000000000"),
        Guid.Parse("00000002-24f6-4000-a000-000000000000"),
        Guid.Parse("00000010-24f6-4000-a000-000000000000"),
        Guid.Parse("00000011-24f6-4000-a000-000000000000"),
        Guid.Parse("00000021-24f6-4000-a000-000000000000"),
        Guid.Parse("00000022-24f6-4000-a000-000000000000"),
        Guid.Parse("00000023-24f6-4000-a000-000000000000"),
        Guid.Parse("00000024-24f6-4000-a000-000000000000"),
        Guid.Parse("00000031-24f6-4000-a000-000000000000"),
        Guid.Parse("00000032-24f6-4000-a000-000000000000"),
        Guid.Parse("0000f000-24f6-4000-a000-000000000000"),
        Guid.Parse("0000f001-24f6-4000-a000-000000000000"),
        Guid.Parse("0000f002-24f6-4000-a000-000000000000"),
        Guid.Parse("0000f003-24f6-4000-a000-000000000000"),
        Guid.Parse("0000f008-24f6-4000-a000-000000000000"),
        Guid.Parse("0000f010-24f6-4000-a000-000000000000"),
        Guid.Parse("0000fffd-24f6-4000-a000-000000000000"),
        Guid.Parse("0000fffe-24f6-4000-a000-000000000000"),
        Guid.Parse("0000ffff-24f6-4000-a000-000000000000"),
    ];

    private int _handshakeCandidateIndex;
    private bool _handshakeProbeExhaustedLogged;

    /// <summary>
    /// 00000011 is the only UUID probe candidate that came back ATT-accepted against the real
    /// device (confirmed in testing - every other untried candidate was genuinely rejected,
    /// see README). ATT acceptance only proves the characteristic is writable, not that the
    /// firmware treated our payload as a valid handshake - a real physical test with an
    /// all-zero payload produced no reaction. Disassembly traced the real payload
    /// (ZEBleDevice's "protocolNumber", a 4-byte value) back to a value read from a
    /// dictionary key at runtime rather than a hardcoded constant - likely originally served
    /// by the same now-dead cloud backend that broke the phone app's UI, so it isn't sitting
    /// anywhere in the binary to recover directly. These are plausible small values worth
    /// sweeping instead of guessing one at a time - 0x00000000 already tested with no effect
    /// so it's omitted.
    /// </summary>
    private static readonly byte[][] HandshakePayloadCandidates =
    [
        [0x01, 0x00, 0x00, 0x00],
        [0x00, 0x00, 0x00, 0x01],
        [0x02, 0x00, 0x00, 0x00],
        [0x00, 0x00, 0x00, 0x02],
        [0xCA, 0x6E, 0x9F, 0x2B], // 0x2b9f6eca little-endian - seen in the binary as a protocol-number comparison constant (ZEBleADevice class dispatch), different context but cheap to try
        [0x2B, 0x9F, 0x6E, 0xCA], // same constant, big-endian
        [0xFF, 0xFF, 0xFF, 0xFF],
    ];

    private int _handshakePayloadIndex;
    private bool _handshakePayloadSweepExhaustedLogged;
    private static readonly Guid HandshakeCharacteristicUuid = Guid.Parse("00000011-24f6-4000-a000-000000000000");

    /// <summary>
    /// Runs after the UUID probe is exhausted, one payload per connection window just like
    /// every other trial loop here. A successful ATT-accepted write falls straight through
    /// into AutoTrialCycleAsync (called unconditionally right after this in
    /// RunAutomatedSequenceAsync) which already sends Get Status and, the first time that
    /// succeeds, the Power Off physical test - so each payload gets a real physical test
    /// automatically, no manual re-triggering needed. Deliberately does NOT stop and wait for
    /// a human to check the purifier between attempts (the ~10-15s reconnect cadence makes
    /// that impractical) - instead it logs every payload tried with a timestamp so a single
    /// "did anything happen, and if so when" check after the whole sweep can be correlated
    /// back to the exact payload from session.log.
    /// </summary>
    private async Task TryHandshakePayloadSweepAsync()
    {
        if (!_characteristicsByUuid.TryGetValue(HandshakeCharacteristicUuid, out var info) || !info.CanWrite)
        {
            _handshakePayloadSweepExhaustedLogged = true;
            return;
        }

        if (_handshakePayloadIndex >= HandshakePayloadCandidates.Length)
        {
            if (!_handshakePayloadSweepExhaustedLogged)
            {
                _handshakePayloadSweepExhaustedLogged = true;
                Log($"HANDSHAKE-PAYLOAD-SWEEP: tried all {HandshakePayloadCandidates.Length} candidate payloads on {HandshakeCharacteristicUuid}. " +
                          "Not repeating this every reconnect - check session.log timestamps against when/if anything physically happened.");
            }
            return;
        }

        var payload = HandshakePayloadCandidates[_handshakePayloadIndex];
        try
        {
            await _connection.WriteAsync(info, payload);
            Log($"HANDSHAKE-PAYLOAD-SWEEP: wrote {ToHex(payload)} to {HandshakeCharacteristicUuid} (candidate {_handshakePayloadIndex + 1}/{HandshakePayloadCandidates.Length}), accepted with no ATT error. Watch/listen now.");
            _handshakePayloadIndex++;
            // _physicalTestSent is normally a one-shot flag for the whole device session (only
            // reset on full service rediscovery) - without clearing it here, the Power Off
            // physical test that AutoTrialCycleAsync fires right after this would only ever
            // run once, for the first payload tried, silently skipping the test for every
            // other candidate in the sweep.
            _physicalTestSent = false;
        }
        catch (Exception ex)
        {
            Log($"HANDSHAKE-PAYLOAD-SWEEP: {ToHex(payload)} rejected: {FormatException(ex)}");
            if (!IsConnectionInterruption(ex))
            {
                _handshakePayloadIndex++;
            }
        }
    }

    /// <summary>
    /// The real app never sends a data-channel command right after discovering
    /// characteristics - disassembly of ZEBleDevice.peripheral:didDiscoverCharacteristicsForService:error:
    /// shows it first writes a 4-byte "protocol number" to a separate characteristic via
    /// writeValue:forCharacteristic:type:1 (WriteWithResponse, i.e. a real ATT-acknowledged
    /// write, not the fire-and-forget WriteWithoutResponse this app has been using for data
    /// candidates) and only calls didFinishHandshake/sendNotification afterward. This app has
    /// never sent anything like that, which would explain 00000012 accepting Get Status
    /// writes with no ATT error yet the device never reacting: the write goes through fine,
    /// the device just never leaves its "no active session" state to act on it.
    ///
    /// We don't know the exact target UUID or protocol-number value yet (the disassembly
    /// trail runs into a giant UUID-matching loop that wasn't worth fully unrolling by hand -
    /// see README). Since this specific handshake write uses WriteWithResponse, though, a
    /// real ATT accept/reject is cheap to get here - so instead of guessing, probe every
    /// still-untried write-capable UUID with a small 4-byte payload and log the real ATT
    /// result for each. Anything that comes back accepted (not "Write Not Permitted") is a
    /// strong candidate to investigate further as the real handshake characteristic.
    /// </summary>
    /// <summary>
    /// One candidate per call, same shape as AutoTrialCycleAsync's pairing/data loops - the
    /// device's normal ~5-10s connect/disconnect cycle only leaves room for a single
    /// WriteWithResponse round-trip per window in practice (confirmed in testing: the first
    /// version of this method tried to walk the whole candidate list in one call and got cut
    /// off after just one candidate, then never resumed because it had already marked itself
    /// done - see README/git history). Advances past a candidate on a genuine ATT
    /// rejection; retries the same one next window if the attempt was merely interrupted by
    /// the disconnect rather than actually rejected.
    /// </summary>
    private async Task TryHandshakeProbeAsync()
    {
        // Same OnConnectionStatusChanged-vs-RefreshServicesAsync race documented on
        // AutoTrialCycleAsync's own empty-dictionary guard: this can run before service
        // discovery has populated anything.
        if (_characteristicsByUuid.Count == 0) return;

        var candidate = NextAvailableCandidate(HandshakeCandidateUuids, ref _handshakeCandidateIndex);
        if (candidate is null)
        {
            if (!_handshakeProbeExhaustedLogged)
            {
                _handshakeProbeExhaustedLogged = true;
                Log("HANDSHAKE-PROBE: exhausted all untried write-capable candidate UUIDs. Not repeating this every reconnect.");
            }
            return;
        }

        byte[] probePayload = [0x00, 0x00, 0x00, 0x00];
        try
        {
            await _connection.WriteAsync(candidate, probePayload);
            Log($"HANDSHAKE-PROBE: {candidate.Uuid} ACCEPTED a 4-byte write with no ATT error - possible handshake characteristic, investigate manually (see Diagnostics tab).");
            _handshakeCandidateIndex++;
        }
        catch (Exception ex)
        {
            Log($"HANDSHAKE-PROBE: {candidate.Uuid} rejected: {FormatException(ex)}");
            if (!IsConnectionInterruption(ex))
            {
                _handshakeCandidateIndex++;
            }
        }
    }

    private async Task TryReadResponseCandidatesAsync()
    {
        foreach (var uuid in ResponseReadCandidateUuids)
        {
            if (!_characteristicsByUuid.TryGetValue(uuid, out var info) || !info.CanRead) continue;
            try
            {
                var data = await _connection.ReadAsync(info);
                LogIncoming(uuid, data, "READ-POLL");
            }
            catch (Exception ex)
            {
                Log($"READ-POLL {uuid} failed: {FormatException(ex)}");
            }
        }
    }

    private int _pairingCandidateIndex;
    private int _dataCandidateIndex;
    private bool _pairingConfirmed;

    private GattCharacteristicInfo? NextAvailableCandidate(Guid[] candidates, ref int index)
    {
        while (index < candidates.Length)
        {
            if (_characteristicsByUuid.TryGetValue(candidates[index], out var info) && info.CanWrite)
            {
                return info;
            }
            index++;
        }
        return null;
    }

    /// <summary>
    /// One trial per call, meant to be invoked once per connected window (see
    /// OnConnectionStatusChanged) so the whole candidate list gets exhausted automatically
    /// across successive auto-reconnects with nobody touching the UI. Finds a working pairing
    /// characteristic first (a write that doesn't throw), locks it in, then does the same for
    /// the data/command characteristic using Get Status as the probe.
    /// </summary>
    private async Task AutoTrialCycleAsync()
    {
        if (_characteristicsByUuid.Count == 0)
        {
            // OnConnectionStatusChanged fires the instant the link comes up, which can be
            // before RefreshServicesAsync has populated anything (this raced and permanently
            // exhausted the candidate index in testing, even though the real candidates were
            // present - the index kept walking forward against an empty dictionary until it
            // ran off the end of the array, before discovery ever got a chance to run).
            // Nothing to trial yet; RefreshServicesAsync's own call after discovery will retry.
            return;
        }

        if (!_pairingConfirmed)
        {
            var candidate = NextAvailableCandidate(PairingCandidateUuids, ref _pairingCandidateIndex);
            if (candidate is null)
            {
                Log("AUTO-TRIAL: exhausted all known pairing candidate UUIDs on this device (both write formats tried on each).");
                await RaiseSwitchToUntriedDeviceAsync();
                return;
            }
            _pairingCharacteristicUuid = candidate.Uuid;
            Log($"AUTO-TRIAL pairing candidate {_pairingCandidateIndex + 1}/{PairingCandidateUuids.Length}: trying {candidate.Uuid} (chunked/header format)...");
            if (await PairAsync())
            {
                _pairingConfirmed = true;
                Log($"AUTO-TRIAL: {candidate.Uuid} accepted the pairing write (chunked) with no error - locking this in. Data-channel trials start next reconnect.");
                return;
            }
            if (_lastWriteWasInterrupted)
            {
                Log($"AUTO-TRIAL: attempt on {candidate.Uuid} was cut off by a disconnect, not rejected - retrying the same candidate next window instead of skipping past it unfairly.");
                return;
            }
            // ATT "Invalid Attribute Value Length" (HRESULT 0x8065000D) seen in testing on a
            // candidate that otherwise looked right - a strong signal the characteristic wants
            // the raw 16-byte key with no data-carousel header, not that it's the wrong UUID.
            Log($"AUTO-TRIAL: chunked write to {candidate.Uuid} failed - trying raw 16-byte (no header) format before moving on...");
            if (await PairRawAsync())
            {
                _pairingConfirmed = true;
                Log($"AUTO-TRIAL: {candidate.Uuid} accepted the RAW pairing write with no error (chunked format was wrong for this one) - locking this in. Data-channel trials start next reconnect.");
                return;
            }
            if (_lastWriteWasInterrupted)
            {
                Log($"AUTO-TRIAL: raw attempt on {candidate.Uuid} was cut off by a disconnect, not rejected - retrying next window.");
                return;
            }
            Log($"AUTO-TRIAL: raw write to {candidate.Uuid} also failed - trying a 1-byte keyId probe before moving on...");
            if (await PairKeyIdAsync())
            {
                Log($"AUTO-TRIAL: {candidate.Uuid} accepted a 1-byte keyId write - this may be a key-slot selector, not the key-write target itself. Not locking in as the pairing characteristic (no actual key was written) - moving to the next candidate for the real key write, but worth investigating manually (see Diagnostics tab).");
            }
            else if (_lastWriteWasInterrupted)
            {
                Log($"AUTO-TRIAL: keyId attempt on {candidate.Uuid} was cut off by a disconnect - retrying next window instead of advancing.");
                return;
            }
            _pairingCandidateIndex++;
            return;
        }

        var dataCandidate = NextAvailableCandidate(DataCandidateUuids, ref _dataCandidateIndex);
        if (dataCandidate is null)
        {
            if (!_dataTrialExhaustedLogged)
            {
                _dataTrialExhaustedLogged = true;
                var pairingDescription = _pairingCharacteristicUuid is { } uuid
                    ? $"pairing via {uuid} was accepted"
                    : "a known-good key was applied directly (pairing skipped)";
                Log($"AUTO-TRIAL: {pairingDescription}, but all known data-channel candidates failed on this device. " +
                          "Manual investigation needed (see Diagnostics tab) - not repeating this message every reconnect.");
            }
            return;
        }
        _dataCharacteristicUuid = dataCandidate.Uuid;
        Log($"AUTO-TRIAL data candidate {_dataCandidateIndex + 1}/{DataCandidateUuids.Length}: trying {dataCandidate.Uuid}, sending Get Status...");
        if (await SendCommandAsync(GuardianProtocol.BuildGetStatusMessage(), "Get Status", AwaitKind.StatusReport) == CommandResult.Ok)
        {
            Log($"AUTO-TRIAL: {dataCandidate.Uuid} accepted Get Status with no error. Watch the Status tab / Diagnostics NOTIFY log for a decoded response - if nothing decodes after a few cycles, this may still be the wrong characteristic even though the write itself didn't error.");
            await TryReadResponseCandidatesAsync();

            if (!_physicalTestSent)
            {
                _physicalTestSent = true;
                // Power On + Speed 5 while already on and in auto mode is ambiguous - auto
                // mode likely keeps controlling speed itself regardless, masking a correctly
                // received command. Power OFF is unambiguous: the fan is audibly running right
                // now, so it stopping is a clear, unmistakable signal.
                //
                // This used to sweep several small counter guesses (0, 1, 2, 10, ...) here on
                // the theory the device might be discarding commands as stale/replayed. Real
                // captured traffic proved that theory both right and much bigger than
                // expected: the real counter was already ~2.26 billion and increments by 1 per
                // message (see README "The counter is not small") - every one of those small
                // guesses was guaranteed to look stale. _counter is now seeded to a safe
                // value past that captured floor once (see KnownDeviceCounterFloor in
                // RunAutomatedSequenceAsync) and SendCommandAsync increments it by 1 per real
                // send, so this just sends once with whatever the current real counter is -
                // no more guessing, and no more clobbering that seeded value back down to 0.
                Log("*** PHYSICAL TEST: sending Power OFF, then Speed 5. Watch/listen for fan STOP or speed change. ***");
                // Burst: several Power Offs across the short connected window (WriteWithoutResponse
                // - ATT accepts even when priming failed; device acting on them is the unknown).
                for (var i = 0; i < 3 && _connection.IsConnected; i++)
                {
                    await SendCommandAsync(GuardianProtocol.BuildSetPower(false), $"Power Off #{i + 1}");
                    await Task.Delay(200);
                }
                if (_connection.IsConnected)
                {
                    await SendCommandAsync(GuardianProtocol.BuildSetPower(true), "Power On");
                    await Task.Delay(200);
                    await SendCommandAsync(GuardianProtocol.BuildSetWind(5), "Speed 5");
                }
            }
        }
        else if (_lastWriteWasInterrupted)
        {
            Log($"AUTO-TRIAL: Get Status to {dataCandidate.Uuid} was cut off by a disconnect, not rejected - retrying the same candidate next window.");
        }
        else
        {
            _dataCandidateIndex++;
        }
    }

    private bool _dataTrialExhaustedLogged;
    private bool _physicalTestSent;

    /// <summary>
    /// Set by every Pair*/SendCommand method right before returning false, so
    /// AutoTrialCycleAsync can tell "the device rejected this" (a real, informative result -
    /// safe to advance to the next candidate) apart from "the link dropped mid-write" (not a
    /// verdict on the candidate at all - retrying the *same* one next window is more honest
    /// than silently skipping past a candidate that never got a fair attempt, which is what
    /// happened to 00000012 in testing: a mid-write disconnect got treated the same as a
    /// hard ATT rejection and the trial moved on without ever confirming or ruling it out).
    /// </summary>
    private bool _lastWriteWasInterrupted;

    /// <summary>
    /// GUARDIAN_PRODUCT_CODES / BWG_PRODUCT_CODES from repo/js/guardian.js. A live console log
    /// from the phone app showed two JM1 devices simultaneously in range - a Purifier
    /// (jm1Type 93240) and a BwGateway accessory (jm1Type 82567) - and the phone app explicitly
    /// discards the Gateway ("Filtered out misidentified Gateway device."). The BLE-advertised
    /// service UUID alone can't tell them apart, but the standard GATT Model Number String
    /// characteristic (0x2A24) reports the product code directly.
    /// </summary>
    private static readonly string[] GuardianProductCodes =
        ["33A700D60A", "EE7C07A00A", "0D15D3D004", "03AD259009", "4DABB74601", "E00DC04E01", "9136315208"];
    private static readonly string[] BwgProductCodes =
        ["95B4B90C09", "BD13D50609", "5430D9BC06", "B25F005C0A", "6080C5E205"];
    private static readonly Guid ModelNumberCharacteristicUuid = Guid.Parse("00002a24-0000-1000-8000-00805f9b34fb");

    /// <summary>null = not yet determined, true = confirmed Purifier, false = confirmed Gateway (skip).</summary>
    private bool? _isConfirmedPurifier;

    private async Task IdentifyDeviceTypeAsync()
    {
        if (!_characteristicsByUuid.TryGetValue(ModelNumberCharacteristicUuid, out var modelChar) || !modelChar.CanRead)
        {
            return;
        }
        try
        {
            var bytes = await _connection.ReadAsync(modelChar);
            var text = Encoding.ASCII.GetString(bytes).Trim('\0', ' ');
            Log($"Device Model Number (0x2A24): \"{text}\"");
            if (GuardianProductCodes.Contains(text, StringComparer.OrdinalIgnoreCase))
            {
                _isConfirmedPurifier = true;
                Log("  -> matches a known Purifier product code (GUARDIAN_PRODUCT_CODES). Confirmed Purifier - proceeding.");
            }
            else if (BwgProductCodes.Contains(text, StringComparer.OrdinalIgnoreCase))
            {
                _isConfirmedPurifier = false;
                Log("  -> matches a known BwGateway product code (BWG_PRODUCT_CODES). This is NOT the purifier. " +
                          "Disconnecting and resuming the scan to find the real Purifier instead - auto-connect can't " +
                          "tell them apart before connecting, since both advertise structurally identical UUIDs.");
                _connection.Dispose();
                ConnectionStatusTextChanged?.Invoke("Disconnected (was Gateway, not Purifier) - rescanning...");
                RescanRequested?.Invoke();
            }
            else
            {
                Log("  -> doesn't match any known product code. Proceeding anyway (unconfirmed device type).");
            }
        }
        catch (Exception ex)
        {
            Log($"Could not read Model Number (0x2A24): {FormatException(ex)}. Proceeding without device-type confirmation.");
        }
    }

    /// <summary>
    /// Optional dev-only shortcut for a locally-recovered key (e.g. extracted from the phone
    /// app's own LocalStorage.sqlite, or from "Add / recover device"), to skip re-recovery
    /// during local testing. Intentionally empty in the public source - a real per-install
    /// recovered key belongs in <c>DeviceNameStore</c> (persisted under LocalAppData), never
    /// hardcoded here, since anything added to this dictionary ships in source control for
    /// anyone who clones the repo to read.
    /// </summary>
    private static readonly Dictionary<string, string> KnownDeviceKeys = new();

    /// <summary>
    /// True when we have a recovered localKey for this JM1 ID (see <see cref="KnownDeviceKeys"/>).
    /// MainForm's catalog uses this to gate auto-connect to devices it can actually authenticate.
    /// </summary>
    public static bool IsKnownDevice(string jm1Id) => KnownDeviceKeys.ContainsKey(jm1Id);

    /// <summary>Returns the hardcoded known plaintext localKey bytes for a JM1 ID, or null.</summary>
    public static byte[]? TryGetKnownKey(string jm1Id) =>
        KnownDeviceKeys.TryGetValue(jm1Id, out var b64) ? Convert.FromBase64String(b64) : null;

    /// <summary>
    /// The real protocol counter observed in a captured session, plus a generous safety
    /// margin - see README.md "The counter is not small". The device tracks a persistent,
    /// strictly-increasing 32-bit counter across every session it's ever had with the
    /// phone; anything at or below whatever it last saw looks like a stale/replayed
    /// message. This is a floor, not the real current value (which this app has no way to
    /// query directly) - the margin exists to comfortably clear however much further the
    /// phone's own counter advanced during the ~1 hour of additional testing that followed
    /// the capture.
    /// </summary>
    // The counter base announced to the device (via the f005 counter-sync block) must
    // exceed whatever base the device last accepted - the observed bases increased
    // monotonically (0x866AD976 -> 0x91AEAFFB -> 0xDE55F679 in a single ~20-min capture,
    // and the phone has run more sessions since), so this is seeded well above the highest
    // observed value (0xDE55F679) with headroom before uint32 wraparound. Tradeoff: if the
    // device strictly enforces monotonic bases, using a high value here could temporarily
    // out-run the phone app until it catches up or wraps - acceptable for getting this
    // working, and revisit if it turns out the device tolerates a window instead (there's a
    // setAcceptableMaxDiffForCounterOfReceive in the SDK suggesting it might).
    private const uint KnownDeviceCounterFloor = 0xF0000000u;

    private async Task RunAutomatedSequenceAsync()
    {
        if (!AutoPairEnabled || _isConfirmedPurifier == false) return;
        if (_primingInProgress && !_primingSucceeded)
        {
            Log("AUTO: skipped — auth still in progress.");
            return;
        }

        EnsureKnownLocalKeyLoaded();
        if (!_primingSucceeded)
        {
            Log("AUTO: auth not complete yet - waiting for AUTH / keepalive retry.");
            return;
        }

        if (_dataCharacteristicUuid is null)
        {
            _dataCharacteristicUuid = Uuid_00000012;
        }

        ControlAvailabilityChanged?.Invoke();
        Log("AUTO: authenticated — Get Status.");
        await SendCommandAsync(
            GuardianProtocol.BuildGetStatusMessage(), "Get Status", AwaitKind.StatusReport);
    }

    private ulong? _connectedAddress;
    /// <summary>While &gt;0, ConnectToAddressAsync owns discovery — skip reconnect rediscovery.</summary>
    private int _connectGate;

    private async Task ConnectToAddressAsync(ulong address, bool resetAuthBackoff = true, bool runPrimingAndAuto = true)
    {
        _connectGate++;
        if (resetAuthBackoff)
        {
            _authFailStreak = 0;
            _nextAuthAttempt = DateTimeOffset.MinValue;
        }
        try
        {
            ConnectionStatusTextChanged?.Invoke("Connecting...");
            await _connection.ConnectAsync(address);
            _connectedAddress = address;
            ConnectionStatusTextChanged?.Invoke($"Connected to {_connection.DeviceName ?? address.ToString("X12")}");

            Log($"LINK-SEC: {_connection.FormatPairingSnapshot()}");

            // Skip obsolete WinRT PairAsync A/B — working path is unencrypted ATT + IoTS/local CRAM.
            _winrtAbPhase = WinrtAbPhase.Done;
            _suppressNoisySecurityProbes = false;
            await RefreshServicesAsync(runPrimingAndAuto);
        }
        catch (Exception ex)
        {
            // No MessageBox here on purpose - this fires from fully-automated reconnect paths
            // too, and a modal dialog blocks the whole UI thread (and every other
            // auto-reconnect attempt behind it) until someone clicks OK. The log (UI panel +
            // session.log file) is the only output that shouldn't block automation.
            ConnectionStatusTextChanged?.Invoke("Connect failed");
            Log($"CONNECT FAILED ({ex.GetType().Name}): {ex.Message}");
            Log($"  stack: {ex.StackTrace}");
            if (ex.InnerException is not null)
            {
                Log($"  inner: {ex.InnerException.GetType().Name}: {ex.InnerException.Message}");
                Log($"  inner stack: {ex.InnerException.StackTrace}");
            }
            if (ex is System.Runtime.InteropServices.COMException comEx)
            {
                Log($"  HRESULT: 0x{comEx.HResult:X8}");
            }

            if (_winrtAbPhase == WinrtAbPhase.AwaitingReconnect)
            {
                Log("WINRT-AB: reconnect failed — marking A/B Done with FAIL.");
                _winrtAbPhase = WinrtAbPhase.Done;
                _suppressNoisySecurityProbes = false;
            }
        }
        finally
        {
            _connectGate--;
        }
    }

    private DateTimeOffset? _lastConnectionStatusChange;

    /// <summary>
    /// EXPERIMENTAL: the connection to this device has cycled disconnect/reconnect every
    /// ~5.3s throughout this whole project, previously assumed to be normal device
    /// behavior. Direct physical observation says otherwise: the purifier's status LED
    /// goes solid (connected) exactly like it does with the real phone app, then comes
    /// back on and starts blinking again while this app still thinks it's connected - the
    /// BLE link is really dropping, repeatedly, on a suspiciously exact schedule. The
    /// phone app's own on-screen debug log (captured earlier in this investigation) shows
    /// a periodic releaseCommunication/stopCommunication[timer]/_startDataCommunication[new]
    /// cycle at the SDK level, suggesting the firmware enforces a session timeout that
    /// needs periodic refreshing - something this app has never done. Testing whether
    /// re-sending the one priming write that's confirmed to reliably succeed (0000f000)
    /// on a short interval keeps the link from ever hitting that timeout.
    /// </summary>
    private readonly System.Windows.Forms.Timer _keepAliveTimer = new() { Interval = 2000 };

    private bool _primingInProgress;
    private bool _securityTriggerProbeInProgress;
    /// <summary>
    /// When true, suppress OnConnectionStatusChanged / keepalive auto-auth. KEY-BLE owns
    /// the link and does its own cloud CRAM; a parallel RunPrimingSequenceAsync was racing
    /// it (session.log 06:42: KEY-BLE getChallenge + AUTH getChallenge → ATT 0x03 on f005).
    /// </summary>
    private bool _suppressAutoAuth;

    private async void OnKeepAliveTick(object? sender, EventArgs e)
    {
        if (!_connection.IsConnected) return;
        // Don't fight the security-trigger sweep for airtime / disconnect churn.
        if (_securityTriggerProbeInProgress) return;
        if (_suppressAutoAuth) return;
        if (_suppressNoisySecurityProbes || _winrtAbPhase != WinrtAbPhase.Done) return;
        if (_primingInProgress || _autoSequenceInProgress) return;

        if (!_primingSucceeded)
        {
            // Never CRAM against disposed handles — wait for reconnect rediscovery.
            if (!_gattReady)
                return;
            if (DateTimeOffset.Now < _nextAuthAttempt)
                return;
            try
            {
                await RunPrimingSequenceAsync();
            }
            catch (Exception ex)
            {
                Log($"KEEPALIVE: priming aborted ({FormatException(ex)}).");
                NoteAuthFailure(FormatException(ex));
            }
            return;
        }

        // Phone-style background status poll. The phone doesn't Get Status after each SET;
        // instead a getStatus() timer (5s in control.html) reconciles the UI. Mirror that
        // here so a SET that the UI updated optimistically gets confirmed shortly after,
        // and so live PM/air-quality/hours keep refreshing while idle.
        // Critical: do NOT freeze polling after a single SET timeout — that was the
        // "works until it fails, then game over" path. Phone keeps polling and only
        // gives up after 6 consecutive GET failures.
        if (DashboardCommandBusy || _recoverInProgress) return;
        if (_pauseStatusPoll) return;
        var pollSec = Math.Clamp(StatusPollIntervalSeconds, 2, 30);
        if (DateTimeOffset.Now - _lastStatusPoll < TimeSpan.FromSeconds(pollSec)) return;
        _lastStatusPoll = DateTimeOffset.Now;
        try
        {
            var poll = await SendCommandAsync(
                GuardianProtocol.BuildGetStatusMessage(),
                "Status poll",
                AwaitKind.StatusReport,
                countTowardRecover: false,
                timeoutMs: 8000);
            if (poll == CommandResult.Ok)
            {
                _consecutiveStatusFailures = 0;
                _consecutiveCommandFailures = 0;
            }
            else
            {
                // Phone stops its refresh timer after 6 misses and shows "no device". On the
                // next user tap it calls _startDataCommunication and gets a fresh session.
                // On Windows the plane can die without the ATT link dropping, so we have to
                // actively recover — otherwise polls keep hammering a dead counter forever.
                _consecutiveStatusFailures++;
                Log(
                    $"POLL: status miss {_consecutiveStatusFailures}/{MaxStatusFailuresBeforeRecover}");
                if (_consecutiveStatusFailures >= MaxStatusFailuresBeforeRecover)
                {
                    Log("POLL: 6 consecutive status misses — recovering session (plane dead).");
                    NoteChanged?.Invoke("Session lost — recovering…");
                    await PurgeAndRecoverAsync("6 consecutive status poll failures");
                    _consecutiveStatusFailures = 0;
                }
            }
        }
        catch (Exception ex)
        {
            Log($"POLL: status poll failed ({FormatException(ex)})");
            _consecutiveStatusFailures++;
        }
        // Do NOT rewrite f000 after auth. That experimental "keepalive" was firing every 2s
        // between a working Get Status and later commands; the device then ignored all
        // subsequent 00000012 traffic (Power On and even a second Get Status).
    }

    private DateTimeOffset _lastStatusPoll = DateTimeOffset.MinValue;

    private bool _autoSequenceInProgress;

    private async void OnConnectionStatusChanged()
    {
        if (InvokeRequired)
        {
            BeginInvoke(OnConnectionStatusChanged);
            return;
        }
        var now = DateTimeOffset.Now;
        var sinceLast = _lastConnectionStatusChange is { } last ? $" (+{(now - last).TotalSeconds:F1}s)" : "";
        _lastConnectionStatusChange = now;
        if (_connection.IsConnected)
        {
            if (_winrtAbPhase == WinrtAbPhase.Done && !_suppressNoisySecurityProbes)
            {
                _keepAliveTimer.Start();
            }
        }
        else
        {
            _keepAliveTimer.Stop();
            // GATT characteristic handles die with the link. Cancel in-flight CRAM and
            // invalidate the dictionary so keepalive cannot write disposed objects.
            try { _primingCts?.Cancel(); } catch { /* ignore */ }
            _primingSucceeded = false;
            _gattReady = false;
            _characteristicsByUuid.Clear();
            _responseWaiter = null;
            _ackWaiter?.TrySetResult(false);
            _ackWaiter = null;
            if (_lastStatus is { } stale)
            {
                StatusChanged?.Invoke(stale, "Stale — link dropped, reconnecting…");
            }
            ControlAvailabilityChanged?.Invoke();
        }
        Log($"Connection status -> {_connection.Status}{sinceLast}");
        ConnectionStatusTextChanged?.Invoke($"{_connection.Status}");

        // GattSession.MaintainConnection reconnects in the background after the device drops
        // the link, but that reconnect never calls back into ConnectToAddressAsync.
        // Characteristic handles from the previous session are disposed — rediscover + re-auth.
        // Skip when ConnectToAddressAsync already owns discovery (_connectGate > 0).
        // Also skip while auth-fail backoff has paused MaintainConnection (quiet reconnect owns that).
        // Also skip during KEY-BLE / quiet probe ownership (_suppressAutoAuth).
        if (_connection.IsConnected && _connectGate == 0 && !_autoSequenceInProgress
            && !_securityTriggerProbeInProgress
            && !_suppressAutoAuth
            && _winrtAbPhase == WinrtAbPhase.Done && !_suppressNoisySecurityProbes
            && !_scheduledReconnectPending)
        {
            _autoSequenceInProgress = true;
            try
            {
                // Let the ACL settle — immediate rediscovery on a flapping link causes ATT 0x03.
                await Task.Delay(1200);
                if (!_connection.IsConnected)
                {
                    Log("AUTO: link flapped again before settle — skipping rediscovery.");
                    return;
                }

                if (!_primingSucceeded)
                {
                    if (DateTimeOffset.Now < _nextAuthAttempt)
                    {
                        var wait = (_nextAuthAttempt - DateTimeOffset.Now).TotalSeconds;
                        Log($"AUTO: link restored — rediscovering GATT only; auth backoff {wait:F0}s.");
                        await RefreshServicesAsync(runPrimingAndAuto: false);
                    }
                    else
                    {
                        Log("AUTO: link restored — rediscovering GATT + re-auth.");
                        await RefreshServicesAsync(runPrimingAndAuto: true);
                    }
                }
                else
                {
                    await RunAutomatedSequenceAsync();
                }
            }
            finally
            {
                _autoSequenceInProgress = false;
            }
        }
    }

    public async Task RefreshServicesAsync(bool runPrimingAndAuto = true)
    {
        if (_refreshServicesInProgress)
        {
            Log("Discovery: skipped — already in progress.");
            return;
        }
        _refreshServicesInProgress = true;
        try
        {
            await RefreshServicesCoreAsync(runPrimingAndAuto);
        }
        finally
        {
            _refreshServicesInProgress = false;
        }
    }

    private bool _refreshServicesInProgress;

    private async Task RefreshServicesCoreAsync(bool runPrimingAndAuto)
    {
        _characteristicsByUuid.Clear();
        _gattReady = false;
        // A fresh, authoritative characteristic list means any earlier trial progress against
        // a possibly-incomplete/stale list is no longer meaningful - start the candidate trial
        // over cleanly rather than risk an index left pointing past the end of a list (see
        // AutoTrialCycleAsync's early-empty-dictionary guard for the bug this used to cause).
        // Also clears pinned characteristics: a UUID pinned against a *different* device can
        // still resolve on this one if both happen to expose the same UUID (they mostly do -
        // this bit a real test, triggering a real pairing write to a leftover stale pin from
        // the previous device instead of being treated as "not pinned").
        _pairingCandidateIndex = 0;
        _dataCandidateIndex = 0;
        _pairingConfirmed = false;
        _pairingCharacteristicUuid = null;
        _dataCharacteristicUuid = null;
        _dataTrialExhaustedLogged = false;
        _physicalTestSent = false;
        _handshakeCandidateIndex = 0;
        _handshakeProbeExhaustedLogged = false;
        _handshakePayloadIndex = 0;
        _handshakePayloadSweepExhaustedLogged = false;
        _chunkSequence = 1;
        _responseChunks.Clear();
        _primingSucceeded = false;
        _jm1ServiceUuid = null;
        try
        {
            // The first GATT operation right after connecting often fails while Windows is
            // still negotiating the link-layer connection; retry a couple of times rather
            // than making the user click Refresh again themselves.
            List<GattServiceInfo>? services = null;
            const int maxAttempts = 4;
            for (var attempt = 1; attempt <= maxAttempts; attempt++)
            {
                try
                {
                    services = await _connection.DiscoverServicesAsync();
                    break;
                }
                catch (Exception ex) when (attempt < maxAttempts)
                {
                    Log($"Service discovery attempt {attempt} failed ({FormatException(ex)}), retrying...");
                    await Task.Delay(800);
                }
            }
            services ??= await _connection.DiscoverServicesAsync();

            foreach (var service in services)
            {
                var isKnownService = IsLikelyJm1ServiceUuid(service.Uuid);
                var jm1Id = isKnownService ? TryExtractJm1UniqueId(service.Uuid) : null;
                if (isKnownService)
                {
                    // Prefer the device-unique advertised service (00000000-24f6-…-0d932b…)
                    // over the generic GATT template service if both match the pattern.
                    if (_jm1ServiceUuid is null ||
                        (jm1Id is not null && service.Uuid.ToString().StartsWith("00000000-", StringComparison.OrdinalIgnoreCase)))
                    {
                        _jm1ServiceUuid = service.Uuid;
                    }
                    Log($"Service {service.Uuid} matches the JM1 service UUID pattern - likely the data/pairing service. Embedded device ID: {jm1Id}");
                }
                foreach (var ch in service.Characteristics)
                {
                    // Multiple JM1-like services can expose the same char UUIDs (generic
                    // 00000001-… template vs device-unique 00000000-…-0d932b…). Writing CRAM
                    // to the template's f005 returns ATT 0x03 and kills the session.
                    if (_characteristicsByUuid.TryGetValue(ch.Uuid, out var existing))
                    {
                        var keep = Jm1ServicePreference(existing.ServiceUuid) >= Jm1ServicePreference(service.Uuid);
                        if (keep) continue;
                    }
                    _characteristicsByUuid[ch.Uuid] = ch;
                }
            }
            Log($"Discovered {services.Count} service(s). masterUUID source={_jm1ServiceUuid}");
            if (_characteristicsByUuid.TryGetValue(Uuid_F005, out var f005Info))
                Log($"AUTH chars bound to service {f005Info.ServiceUuid} (f000/f004/f005/f012)");

            // Hand the raw discovered structure to MainForm so it can rebuild the Diagnostics
            // GATT tree (a UI control that stays on MainForm). The winning-characteristic
            // dedup above lives in _characteristicsByUuid, which MainForm reads back via
            // Jm1ServicePreference to reproduce exactly which chars are shown.
            ServicesDiscovered?.Invoke(services);

            _gattReady = _characteristicsByUuid.Count > 0;

            if (!runPrimingAndAuto)
            {
                Log("Discovery-only refresh (auth deferred).");
                return;
            }

            // Brief settle — first GATT writes right after rediscovery are flaky on WinRT.
            await Task.Delay(200);

            // Auth owns CCCDs for ffff / 00000010 / 00000013 — do not subscribe-everything first.
            await RunPrimingSequenceAsync();
            // If another caller owns priming, do not race Identify/Get Status on a half-ready link.
            // FinishDataPlaneAsync triggers Get Status when auth actually completes.
            if (!_primingSucceeded)
            {
                Log("Discovery: auth not finished on this pass — Get Status deferred to AUTH success.");
                return;
            }
            await IdentifyDeviceTypeAsync();
            await RunAutomatedSequenceAsync();
        }
        catch (Exception ex)
        {
            _gattReady = false;
            Log($"Service discovery failed: {FormatException(ex)}");
        }
    }

    /// <summary>
    /// Higher = prefer this service when the same characteristic UUID appears on more than one.
    /// Device-unique 00000000-24f6-…-0d932b beats the generic 00000001 template.
    /// </summary>
    public int Jm1ServicePreference(Guid serviceUuid)
    {
        var text = serviceUuid.ToString();
        if (text.StartsWith("00000000-", StringComparison.OrdinalIgnoreCase))
        {
            var id = TryExtractJm1UniqueId(serviceUuid);
            if (id is not null &&
                id.Equals(Jm1Id, StringComparison.OrdinalIgnoreCase))
                return 40;
            return 30;
        }
        if (IsLikelyJm1ServiceUuid(serviceUuid))
        {
            // 00000001-… and other template JM1 services — last resort for CRAM.
            if (text.StartsWith("00000001-", StringComparison.OrdinalIgnoreCase))
                return 5;
            return 10;
        }
        return 0;
    }

    private void OnCharacteristicValueChanged(Guid uuid, byte[] data)
    {
        if (InvokeRequired)
        {
            BeginInvoke(() => OnCharacteristicValueChanged(uuid, data));
            return;
        }
        if (uuid == Uuid_00000010)
        {
            // Real protocol response channel - framed in the same 3-byte-header chunks as
            // outbound sends (see GuardianChunking / README "The real protocol"), not a
            // directly-decodable ASPE/encrypted blob on its own, so it needs its own
            // reassembly path rather than the generic LogIncoming/TryDecodeAspe one below.
            OnDataChannelChunkReceived(data);
            return;
        }
        if (uuid == Uuid_00000013)
        {
            // Device ACK channel — usually a single 0x00, not ASPE. This is the transport
            // ACK confirming our outbound block was received; release the sender's waiter so
            // it stops retransmitting.
            Log($"NOTIFY {uuid}  ACK {ToHex(data)}");
            _ackWaiter?.TrySetResult(true);
            return;
        }
        LogIncoming(uuid, data, "NOTIFY");
    }

    /// <summary>Chunks accumulated so far for the response currently being reassembled.
    /// Cleared whenever a chunk marked IsFirst arrives, so a dropped/incomplete previous
    /// response can't corrupt the next one.</summary>
    private readonly List<(byte Index, byte[] Payload)> _responseChunks = [];

    private async void OnDataChannelChunkReceived(byte[] data)
    {
        try
        {
            var header = GuardianChunking.ParseHeader(data);
            var payload = GuardianChunking.StripHeader(data);
            if (header.IsFirst)
            {
                _responseChunks.Clear();
            }
            _responseChunks.Add((header.Index, payload));
            Log($"NOTIFY {Uuid_00000010} chunk idx={header.Index} seq={header.Sequence} first={header.IsFirst} last={header.IsLast} len={payload.Length}: {ToHex(payload)}");

            if (!header.IsLast) return;

            var reassembled = _responseChunks.OrderBy(c => c.Index).SelectMany(c => c.Payload).ToArray();
            _responseChunks.Clear();

            if (_localKey is null) return;
            var decoded = GermGuardianCrypto.Decode(reassembled, _localKey);
            if (decoded is null)
            {
                Log($"  reassembled {reassembled.Length} bytes but decode failed (bad length or CRC16): {ToHex(reassembled)}");
                return;
            }
            if (decoded.Length < 10)
            {
                Log($"  decoded rawCommand too short ({decoded.Length} bytes) to contain the 10-byte header.");
                return;
            }
            var aspePayload = decoded[10..];
            Log($"  decoded response OK: header={ToHex(decoded[..10])} aspePayload={ToHex(aspePayload)}");
            var result = ClassifyAndDecodeAspe(aspePayload, "ASPE(response)");

            // Matches the real app's observed behavior: ack every fully-reassembled
            // response back to the device on 00000011 — before releasing the send waiter
            // so the next command cannot race the ACK write.
            if (_characteristicsByUuid.TryGetValue(Uuid_00000011, out var ackChar))
            {
                try
                {
                    await _connection.WriteAsync(ackChar, [0x00], forceWriteWithoutResponse: true);
                    Log($"  ACK sent to {Uuid_00000011}.");
                }
                catch (Exception ex)
                {
                    Log($"  ACK to {Uuid_00000011} failed: {FormatException(ex)}");
                }
            }

            if (result is { } cmdResult)
                _responseWaiter?.TrySetResult(cmdResult);
        }
        catch (Exception ex)
        {
            Log($"Failed to process {Uuid_00000010} chunk: {FormatException(ex)}");
        }
    }

    public void LogIncoming(Guid uuid, byte[] data, string label)
    {
        Log($"{label} {uuid}  {ToHex(data)}");
        if (DecodeAspeEnabled)
        {
            TryDecodeAspe(data);
        }
    }

    private void TryDecodeAspe(byte[] data)
    {
        if (TryDecodeAspeFrom(data, "ASPE"))
        {
            return;
        }

        // Fall back to treating the bytes as an encrypted response (untested assumption -
        // the original app's responses are believed to be sent in the clear, but if that
        // turns out to be wrong, this recovers a rawCommand-shaped payload to re-parse).
        if (_localKey is not null)
        {
            var decoded = GermGuardianCrypto.Decode(data, _localKey);
            if (decoded is not null)
            {
                Log("  (decrypted with current key, retrying ASPE parse on plaintext)");
                TryDecodeAspeFrom(decoded, "ASPE(decrypted)");
            }
        }
    }

    /// <summary>
    /// Decodes ASPE and returns a CommandResult when this frame should complete the
    /// current send waiter; null means "informational / wrong phase, keep waiting".
    /// </summary>
    private CommandResult? ClassifyAndDecodeAspe(byte[] data, string label)
    {
        try
        {
            var fetch = Aspe.FetchMessage(data);
            if (fetch is null)
            {
                Log($"  ({label}: incomplete frame)");
                return null;
            }
            var (message, consumed) = fetch.Value;
            Log($"  {label}: type={message.Type} consumed={consumed}/{data.Length}");

            CommandResult? forWaiter = null;
            if (message.Type == Aspe.MessageType.Response)
            {
                var rt = message.GetResponse();
                Log($"  ASPE Response code={rt} ({(rt is Aspe.ResponseType.Success ? "OK" : "device rejected/error")})");
                forWaiter = rt is Aspe.ResponseType.Success ? CommandResult.Ok : CommandResult.Rejected;
            }
            else if (message.Type == Aspe.MessageType.DataResponse)
            {
                var blocks = message.GetDataResponse();
                if (blocks is not null)
                {
                    Log($"  ASPE DataResponse: {string.Join(", ", blocks.Select(b => $"type=0x{b.DataType:X2}:{b.ResponseType}"))}");
                    var allOk = blocks.All(b => b.ResponseType == Aspe.ResponseType.Success);
                    // GET_DATA's DataResponse is only an ACK — keep waiting for InputReport.
                    if (_awaitKind == AwaitKind.SetAck)
                        forWaiter = allOk ? CommandResult.Ok : CommandResult.Rejected;
                }
            }

            var status = GuardianProtocol.TryParseFromMessage(message);
            if (status is not null)
            {
                UpdateStatus(status);
                if (_awaitKind == AwaitKind.StatusReport)
                    forWaiter = CommandResult.Ok;
            }
            return forWaiter;
        }
        catch (Aspe.AspeException ex)
        {
            Log($"  ({label} decode failed: {ex.Message})");
            return null;
        }
    }

    private bool TryDecodeAspeFrom(byte[] data, string label)
    {
        try
        {
            // Diagnostic decode only — waiter completion happens in OnDataChannelChunkReceived.
            if (Aspe.FetchMessage(data) is null)
            {
                Log($"  ({label}: incomplete frame)");
                return false;
            }
            _ = ClassifyAndDecodeAspe(data, label);
            return true;
        }
        catch (Aspe.AspeException ex)
        {
            Log($"  ({label} decode failed: {ex.Message})");
            return false;
        }
    }

    private void UpdateStatus(GuardianProtocol.Status status, string? sourceNote = null)
    {
        _lastStatus = status;
        if (status.Power)
            _lastOnSettings = status;
        var note = sourceNote ?? "Live from device";
        StatusChanged?.Invoke(status, note);
    }

    // ---- Pure identity helpers duplicated from MainForm so the session has no back-reference
    // to the UI class. These are the JM1 service-UUID decoders (see MainForm for the full
    // derivation); kept byte-for-byte identical. ----

    private static readonly Regex Jm1UuidIdPattern = new(
        @"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{2}([0-9a-f]{2})-[0-9a-f]{4}-([0-9a-f]{6})[0-9a-f]{6}$",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static string? TryExtractJm1UniqueId(Guid uuid)
    {
        var m = Jm1UuidIdPattern.Match(uuid.ToString());
        return m.Success ? (m.Groups[1].Value + m.Groups[2].Value).ToUpperInvariant() : null;
    }

    private static bool IsLikelyJm1ServiceUuid(Guid uuid)
    {
        var s = uuid.ToString();
        return s.Length == 36 &&
               s.AsSpan(9, 4).Equals("24f6", StringComparison.OrdinalIgnoreCase) &&
               s.AsSpan(14, 2).Equals("40", StringComparison.OrdinalIgnoreCase) &&
               s.AsSpan(19, 4).Equals("a000", StringComparison.OrdinalIgnoreCase);
    }

    private static string ToHex(byte[] data) => string.Join(" ", data.Select(b => b.ToString("X2")));

    /// <summary>
    /// Some WinRT-originated exceptions (esp. COMException from a BLE operation that
    /// timed out or got interrupted by a link drop) have an empty Message. Always include
    /// the type name and HRESULT so a failure is never logged as a blank string.
    /// </summary>
    private static string FormatException(Exception ex)
    {
        var msg = string.IsNullOrWhiteSpace(ex.Message) ? "(no message)" : ex.Message;
        var hresult = ex is System.Runtime.InteropServices.COMException or System.Runtime.InteropServices.ExternalException
            ? $" HRESULT=0x{ex.HResult:X8}"
            : "";
        return $"{ex.GetType().Name}: {msg}{hresult}";
    }
}
