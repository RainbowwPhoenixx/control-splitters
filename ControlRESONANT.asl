state("CONTROLResonant") { }

startup
{
	vars.hookTargets = new Dictionary<string, SigScanTarget> {
		{ "questAdd", new SigScanTarget(0, "48 8D 55 ?? C5 F8 77 E8 ?? ?? ?? ?? 41 B8 79 BD D4 D0 49 8B 54 ?? 10") },
		{ "questRemoved", new SigScanTarget(0, "48 83 C1 40 4C 8D 44 24 30 48 8D 55 ?? E8 ?? ?? ?? ??") },
		{ "posHook", new SigScanTarget(0, "C5 F8 10 74 01 10 8B 42 ?? 85 C0 74 ?? 48 89 7C 24 70") },
		{ "cutsceneSite", new SigScanTarget(0, "C5 FB 11 44 24 ?? 48 8B 48 10 44 38 69 60 74 ?? 41 C6 46 01 01 44 38 69 61") }
	};
	vars.questCaves = new Dictionary<string, IntPtr>();
	vars.originalHookCode = new Dictionary<IntPtr, byte[]>();
	vars.cutsceneCave = IntPtr.Zero;
	vars.playerPositionCave = IntPtr.Zero;
	vars.playerPosition = null;
	vars.timelineCave = IntPtr.Zero;
	vars.globalID = null;
	vars.currentCutsceneID = 0UL;
	vars.lastSplitCutsceneID = 0UL; //ID of the last cutscene we split on

	vars.splitPositions = new[] { //make sure every one of these has a setting added under position_splits
		Tuple.Create("dancer_start", new Vector3f(-259.6f, -27.0f, 1008.4f), 1.0f),
		Tuple.Create("sinkhole_bedrock", new Vector3f(522.0f, -190.0f, -82.0f), 12.0f), //respawn point is 12m away, respawn Y is -241.9
		Tuple.Create("parallel_start", new Vector3f(-1046.1f, 33.5f, 2170.5f), 1.0f),
		Tuple.Create("proxy_start", new Vector3f(-947.2f, -794.0f, -659.5f), 1.0f),
		Tuple.Create("factor_start", new Vector3f(-357.2f, 104.2f, 1952.1f), 1.0f),
	};
	vars.splittedPositions = new HashSet<string>();

	Func<Vector3f, Vector3f, float, bool> posInRange =
		(a, b, range) => {
			return
				Math.Abs(a.X - b.X) <= range &&
				Math.Abs(a.Y - b.Y) <= (range * 0.5f) &&
				Math.Abs(a.Z - b.Z) <= range;
		};
	vars.posInRange = posInRange;

	settings.Add("cutscene_splits", true, "Split on cutscenes");
	settings.Add("position_splits", true, "Position-based splits");
	/*settings.CurrentDefaultParent = "position_splits";
		settings.Add("dancer_start", "true", "Dancer fight start");
		settings.Add("sinkhole_bedrock", true, "Sinkhole checkpoint when hitting bedrock");
		settings.Add("parallel_start", true, "Transition to Hedron Parallel");
		settings.Add("factor_start", true, "Transition to Hedron Factor");
	settings.CurrentDefaultParent = null;*/
	//settings.Add("debug_settings", false, "Splitter debugging");
	//settings.CurrentDefaultParent = "debug_settings";
		settings.Add("debug_position", false, "[DEBUG] Print player player position");
	//settings.CurrentDefaultParent = null;
}

init
{
	var module = modules.First();
	var versionInfo = module.FileVersionInfo;
	switch (versionInfo.FileVersion)
	{
		case "0.568.690.9":	version = "1.5.0";	break; //2026-12-10 update, exe version 0.568.690.9, exe size 106704896
		case "0.564.629.5":	version = "1.4.2";	break; //2026-10-8 hotfix, exe version 0.564.629.5, exe size 103813120
		case "0.564.478.0":	version = "1.4.1";	break; //2026-10-2 hotfix, exe version 0.564.478.0, exe size 104734720
		case "0.564.208.5":	version = "1.4.0";	break; //2026-10-01 update, exe version 0.564.208.5, exe size 104701952
		case "0.563.737.9":	version = "1.3.3";	break; //day 1 patch, exe version is 0.563.737.9, exe size 103813120
		case "0.563.540.8":	version = "1.3.2";	break; //day 0 version (reviewer copy), exe version is 0.563.540.8, exe size 104820736
		default:
			print("UNKNOWN VERSION: " + "FileVersion: " + versionInfo.FileVersion.ToString() + " - ModuleMemorySize: " + module.ModuleMemorySize.ToString());
			break;
	}

	var scanner = new SignatureScanner(game, module.BaseAddress, module.ModuleMemorySize);

	// menu state, we get it from the init function from the game then deref to 0x40
	var menuStateDisplacement = scanner.Scan(new SigScanTarget(9, "0F 8F ?? ?? ?? ?? 48 8D 05 ?? ?? ?? ?? 48 89 45 ?? 48 8D 55 ?? 48 8D 8F A8 00 00 00 E8 ?? ?? ?? ?? 90"));
	if (menuStateDisplacement == IntPtr.Zero)
		throw new InvalidOperationException("Could not find the menu state pointer.");
	var menuStatePointer = menuStateDisplacement + sizeof(int) + game.ReadValue<int>(menuStateDisplacement);
	vars.menuState = new MemoryWatcher<int>(new DeepPointer(menuStatePointer, 0x40));

	var caves = (Dictionary<string, IntPtr>)vars.questCaves;
	var originals = (Dictionary<IntPtr, byte[]>)vars.originalHookCode;
	var targets = (Dictionary<string, SigScanTarget>)vars.hookTargets;
	var hookSites = new Dictionary<string, IntPtr>();

	// find jmp offset for questRemoved since 1.5.0 changed the instruction length for the jmp to work
	var questCallTarget = new SigScanTarget(0, "C5 F8 77 E8"); // vzeroupper; call rel32
	foreach (var target in targets) {
		var site = scanner.Scan(target.Value);
		if (target.Key == "questRemoved" && site != IntPtr.Zero) {
			var vzeroupper = new SignatureScanner(game, site - 20, 20).Scan(questCallTarget);
			site = new SignatureScanner(game, vzeroupper - 5, 5).Scan(new SigScanTarget(0, "48 8D"));
		}
		hookSites.Add(target.Key, site);
	}

	var timelineSite = scanner.Scan(new SigScanTarget(0, "40 53 56 48 83 EC 78 48 8B F1 48 8B D1 48 8D 8C 24 98 00 00 00 41 B8 01 00 00 00 E8 ?? ?? ?? ?? 48 8B 94 24 98 00 00 00 41 B8 01 00 00 00 48 8B CE E8 ?? ?? ?? ?? 4C 8D 05 ?? ?? ?? ?? BA 02 00 00 00 48 8B CE 48 8B D8 E8 ?? ?? ?? ?? 8B 13"));
	var findGlobalID = scanner.Scan(new SigScanTarget(0, "48 89 5C 24 08 48 89 74 24 10 57 48 83 EC 20 48 8B 19 8B CA 48 8B 83 ?? ?? ?? ?? ?? 48 8B 83 30 85 05 00 48 8B 14 C8 ?? B8 FF FF 00 00 66 3B D0 74 ?? 48 8B F2 48 C1 EE 20 0F B7 CA 0F B7 FA 48 81 C1 22 0C 00 00 48 C1 E1 05 8B 54 19 24 41 B8 C9 2D 37 58"));

	game.Suspend();
	try {
		// for quests
		foreach (var quest in new[] { "questAdd", "questRemoved" }) {
			IntPtr site;
			if (!hookSites.TryGetValue(quest, out site)) continue;
			var vzeroupperOffset = new SignatureScanner(game.ReadBytes(site, 16)).Scan(questCallTarget).ToInt32();
			var callOffset = vzeroupperOffset + 3;
			var original = game.ReadBytes(site, callOffset + 5);
			var resumeAt = site + original.Length;
			var callTarget = resumeAt + BitConverter.ToInt32(original, callOffset + 1);

			var bytecode = new List<byte>(new byte[8]); // this event's saved RDI
			var codeOffset = bytecode.Count;
			bytecode.AddRange(new byte[] { 0x48, 0x89, 0x7A, 0xF8 }); // mov [rdx-8],rdi
			bytecode.AddRange(original.Take(callOffset)); // replay up to the call rel32
			bytecode.AddRange(new byte[] { 0xFF, 0x15, 6, 0, 0, 0 }); // call [rip+6]
			bytecode.AddRange(new byte[] { 0xFF, 0x25, 8, 0, 0, 0 }); // jmp  [rip+8]
			bytecode.AddRange(BitConverter.GetBytes(callTarget.ToInt64()));
			bytecode.AddRange(BitConverter.GetBytes(resumeAt.ToInt64()));

			var cave = game.AllocateMemory(bytecode.Count);
			var caveEntry = cave + codeOffset;
			var entry = new List<byte> { 0x48, 0xBA }; // mov rdx,caveEntry
			entry.AddRange(BitConverter.GetBytes(caveEntry.ToInt64()));
			entry.AddRange(new byte[] { 0xFF, 0xE2 }); // jmp rdx
			entry.AddRange(Enumerable.Repeat((byte)0x90, original.Length - entry.Count));

			game.WriteBytes(cave, bytecode.ToArray());
			game.WriteBytes(site, entry.ToArray());
			originals.Add(site, original);
			caves.Add(quest, cave);
		}

		var absoluteJump = new byte[] { 0xFF, 0x25, 0, 0, 0, 0 }; // jmp qword ptr [rip]
		IntPtr posSite;
		if (hookSites.TryGetValue("posHook", out posSite)) {
			// vmovups; mov eax,[rdx+58]; test eax,eax; je rel8; mov [rsp+70],rdi
			var posOriginal = game.ReadBytes(posSite, 18);
			var posCode = new List<byte>(new byte[8]); // captured transform pointer at cave base
			var posCodeOffset = posCode.Count;
			var posBranchTarget = posSite + 13 + (sbyte)posOriginal[12];
			var posResume = posSite + posOriginal.Length;
			posCode.AddRange(new IEnumerable<byte>[] {
				new byte[] {
					0x41, 0x53,                               // push r11
					0x4C, 0x8D, 0x1C, 0x01,                   // lea r11,[rcx+rax]
					0x4C, 0x89, 0x1D, 0xEB, 0xFF, 0xFF, 0xFF, // mov [rip-21],r11; save at cave base
					0x41, 0x5B                                // pop r11
				},
				posOriginal.Take(11),         // replay vmovups, mov and test
				new byte[] { 0x75, 0x0E },    // jne over the branch-target jump
				absoluteJump,
				BitConverter.GetBytes(posBranchTarget.ToInt64()),
				posOriginal.Skip(13).Take(5), // replay mov [rsp+70],rdi
				absoluteJump,
				BitConverter.GetBytes(posResume.ToInt64())
			}.SelectMany(bytes => bytes));

			var posCave = game.AllocateMemory(posCode.Count);
			var posJump = new List<byte>(absoluteJump);
			posJump.AddRange(BitConverter.GetBytes((posCave + posCodeOffset).ToInt64()));
			posJump.AddRange(Enumerable.Repeat((byte)0x90, posOriginal.Length - posJump.Count));
			game.WriteBytes(posCave, posCode.ToArray());
			game.WriteBytes(posSite, posJump.ToArray());
			originals.Add(posSite, posOriginal);
			vars.playerPositionCave = posCave;
			vars.playerPosition = new MemoryWatcher<Vector3f>(new DeepPointer(posCave, 0x10));
		}
		IntPtr cutsceneSite;
		if (hookSites.TryGetValue("cutsceneSite", out cutsceneSite)) {
			var originalCutsceneCode = game.ReadBytes(cutsceneSite, 14);
			var cutsceneResumeAt = cutsceneSite + originalCutsceneCode.Length; // original je

			var cutsceneCode = new List<byte>(new byte[8]); // saved R14 at the cave base
			var cutsceneCodeOffset = cutsceneCode.Count;
			cutsceneCode.AddRange(originalCutsceneCode); // vmovsd; mov rcx,[rax+10]; cmp
			cutsceneCode.AddRange(new byte[] {
				0x74, 0x07,                              // je over the store
				0x4C, 0x89, 0x35, 0xE1, 0xFF, 0xFF, 0xFF // mov [rip-31],r14 -> cave base
			});
			cutsceneCode.AddRange(absoluteJump);
			cutsceneCode.AddRange(BitConverter.GetBytes(cutsceneResumeAt.ToInt64()));

			var cutsceneCave = game.AllocateMemory(cutsceneCode.Count);
			var cutsceneEntry = cutsceneCave + cutsceneCodeOffset;
			var entryJump = new List<byte>(absoluteJump);
			entryJump.AddRange(BitConverter.GetBytes(cutsceneEntry.ToInt64()));
			game.WriteBytes(cutsceneCave, cutsceneCode.ToArray());
			game.WriteBytes(cutsceneSite, entryJump.ToArray());
			originals.Add(cutsceneSite, originalCutsceneCode);
			vars.cutsceneCave = cutsceneCave;
		}

		vars.inCutscene = new MemoryWatcher<bool>(new DeepPointer((IntPtr)vars.cutsceneCave, 0x01)) {
			FailAction = MemoryWatcher.ReadFailAction.SetZeroOrNull
		};

		var timelineOriginal = game.ReadBytes(timelineSite, 32); // prologue through the final call rel32
		var timelineResume = timelineSite + timelineOriginal.Length;
		var checkLiveEntity = timelineResume + BitConverter.ToInt32(timelineOriginal, timelineOriginal.Length - sizeof(int));

		var timelineCode = new List<byte>(new byte[8]); // latest GlobalID, or zero
		var timelineCodeOffset = timelineCode.Count;
		timelineCode.AddRange(timelineOriginal.Take(timelineOriginal.Length - 5)); // replay setup before the call
		timelineCode.AddRange(new byte[] { 0x48, 0xB8 }); // mov rax, CheckLiveEntity
		timelineCode.AddRange(BitConverter.GetBytes(checkLiveEntity.ToInt64()));
		timelineCode.AddRange(new byte[] { 0xFF, 0xD0 }); // call rax; original handle output is at [rsp+0x98]

		timelineCode.AddRange(new byte[] {
			0x31, 0xC0,                               // xor eax,eax; zero result if no live location
			0x48, 0x8B, 0x4E, 0x78,                   // mov rcx,[rsi+0x78]; pointer to world
			0x48, 0x85, 0xC9,                         // test rcx,rcx
			0x74, 0x2D,                               // je save result
			0x4C, 0x8B, 0x01,                         // mov r8,[rcx]; world
			0x4D, 0x8B, 0x80, 0x30, 0x85, 0x05, 0x00, // mov r8,[r8+0x58530]; locations
			0x8B, 0x94, 0x24, 0x98, 0x00, 0x00, 0x00, // mov edx,[rsp+0x98]; slot from handle
			0x66, 0x41, 0x83, 0x3C, 0xD0, 0xFF,       // cmp word ptr [r8+rdx*8],0xFFFF
			0x74, 0x14,                               // je save result
			0x48, 0xB8                                // mov rax, FindGlobalID
		});
		timelineCode.AddRange(BitConverter.GetBytes(findGlobalID.ToInt64()));
		timelineCode.AddRange(new byte[] {
			0xFF, 0xD0,             // call rax; FindGlobalID(&world, slot)
			0x48, 0x85, 0xC0,       // test rax,rax
			0x74, 0x03,             // je save result
			0x48, 0x8B, 0x00        // mov rax,[rax]; GlobalID
		});
		int globalIDDisplacement = -(timelineCode.Count + 7);
		timelineCode.AddRange(new byte[] { 0x48, 0x89, 0x05 }); // mov [rip+disp32],rax; save at cave base
		timelineCode.AddRange(BitConverter.GetBytes(globalIDDisplacement));
		timelineCode.AddRange(absoluteJump);
		timelineCode.AddRange(BitConverter.GetBytes(timelineResume.ToInt64()));

		var timelineCave = game.AllocateMemory(timelineCode.Count);
		var timelineEntry = new List<byte>(absoluteJump);
		timelineEntry.AddRange(BitConverter.GetBytes((timelineCave + timelineCodeOffset).ToInt64()));
		timelineEntry.AddRange(Enumerable.Repeat((byte)0x90, timelineOriginal.Length - timelineEntry.Count));
		game.WriteBytes(timelineCave, timelineCode.ToArray());
		game.WriteBytes(timelineSite, timelineEntry.ToArray());
		originals.Add(timelineSite, timelineOriginal);
		vars.timelineCave = timelineCave;
	} finally {
		game.Resume();
	}
}

update
{
	vars.menuState.Update(game);
	vars.playerPosition.Update(game);
	vars.inCutscene.Update(game);

	if (settings["debug_position"] && vars.playerPosition.Changed)
	{
		print(
		"X: " + vars.playerPosition.Current.X + " " +
		"Y: " + vars.playerPosition.Current.Y + " " +
		"Z: " + vars.playerPosition.Current.Z
		);
	}

	foreach (dynamic component in timer.Layout.Components) { //show position in text component
		if (component.GetType().Name == "TextComponent"
			&& component.Settings.Text1 == "Position") {
			component.Settings.Text2 =
				"X: " + vars.playerPosition.Current.X.ToString("0.0") + " " +
				"Y: " + vars.playerPosition.Current.Y.ToString("0.0") + " " +
				"Z: " + vars.playerPosition.Current.Z.ToString("0.0");
			break;
		}
	}

	ulong? globalID = null;
	if (vars.inCutscene.Current)
	{
		ulong timelineGlobalID = game.ReadValue<ulong>((IntPtr)vars.timelineCave);
		if (timelineGlobalID != 0) {
			globalID = timelineGlobalID;
			if (timelineGlobalID != (ulong)vars.currentCutsceneID) {
				print("cutscene: 0x" + timelineGlobalID.ToString("X") + " is playing");
				vars.currentCutsceneID = timelineGlobalID;
			}
		}
	}
	else if (vars.inCutscene.Old)
	{
		if (vars.currentCutsceneID != 0)
			print("cutscene: 0x" + vars.currentCutsceneID.ToString("X") + " finished playing");
		else
			print("cutscene finished playing (??)");
	}
	else //if (!vars.inCutscene.Current && !vars.inCutscene.Old)
	{
		vars.currentCutsceneID = 0UL;
	}
	vars.globalID = globalID; //only update this if globalID isn't null?

	vars.questCompleted = false;
	foreach (var quest in (Dictionary<string, IntPtr>)vars.questCaves) {
		var savedRdi = game.ReadPointer(quest.Value);
		if (savedRdi == IntPtr.Zero) continue;

		var questName = game.ReadString(savedRdi + 0x10, ReadStringType.UTF8, 256);
		print(quest.Key + ": " + questName);
		if (game.WriteValue<long>(quest.Value, 0L) && quest.Key == "questRemoved") {
			if (!string.IsNullOrEmpty(questName) && !questName.Any(char.IsControl) //valid string
				&& questName != "DQ_S3P1D_ARISH_DEBRIEF_TITLE" //NOTES: Jesse Sightings
				&& questName != "DQ_S3P6_COLLAPSE_MIDPOINT_TITLE") //Arish's Briefing
			{
				vars.questCompleted = true;
			}
		}
	}

	if (vars.menuState.Current != vars.menuState.Old) {
		print("current state: " + vars.menuState.Current.ToString());
	}
}

reset
{
	return (!vars.inCutscene.Current && vars.inCutscene.Old
		&& vars.currentCutsceneID == 0x2918F3506149009C);
}

onStart
{
	vars.splittedPositions.Clear();
}

start
{
	return (!vars.inCutscene.Current && vars.inCutscene.Old
		&& vars.currentCutsceneID == 0x2918F3506149009C);
}

split
{
	if (vars.inCutscene.Current && !vars.inCutscene.Old) { //cutscene just started
		switch ((UInt64)vars.currentCutsceneID)
		{
			case 0x302E51AFE59E009C:	//artist start
			case 0x1CBD0CCCD9C1809C:	//deserter start
			case 0xD29E8CC61DF809C:		//transition to fight hedron parallel?
			case 0x3F4F10D5D0B809C:		//hedron parallel kill
			case 0x207287ECFA99409C:	//hedron proxy kill
			case 0x1C92456CA22F409C:	//hedron factor kill (MAYBE REMOVE)
			case 0x3FF095FFB912409C:	//transition to hedron proxy/factor fight
			case 0x269EC6A29372409C:	//hedron boss start
			case 0xAFC3CB78259809C:		//hedron phase 1/2/3 finish
			case 0x2226B526C333009C:	//final cutscene
				return (settings["cutscene_splits"] && vars.currentCutsceneID != vars.lastSplitCutsceneID);
			case 0x21C2A85CAE30809C:	//second hedron finisher between phases
				vars.lastSplitCutsceneID = 0UL;	//hack for splitting on all 3 phases,
				return false;					//since we don't want to split on the same thing twice (the same cutscene triggers twice for each)
												//but all 3 finishers have the same id
		}
	}
	
	if (!vars.inCutscene.Current && vars.inCutscene.Old) { //cutscene just ended or was skipped
		switch ((UInt64)vars.currentCutsceneID)
		{
			case 0x20AE85F8BB81409C:	//orientation fault end
			case 0x851FC7E65E9009C:		//cfd switch cutscene
				return (settings["cutscene_splits"] && vars.currentCutsceneID != vars.lastSplitCutsceneID);
		}
	}

	if (settings["position_splits"] && vars.playerPosition.Changed) 
	{
		var curPos = vars.playerPosition.Current;

		if (!float.IsNaN(curPos.X) && !float.IsNaN(curPos.Y) && !float.IsNaN(curPos.Z)) {
			foreach(var p in (Tuple<string, Vector3f, float>[])vars.splitPositions) {
				//if (!settings[p.Item1])
				//	continue;

				if (vars.splittedPositions.Contains(p.Item1))
					continue;

				if (vars.posInRange(curPos, p.Item2, p.Item3)) {
					vars.splittedPositions.Add(p.Item1);
					print("position splitting for " + p.Item1);
					return true;
				}
			}
		}
	}
	
	return vars.questCompleted;
}

onSplit
{
	vars.lastSplitCutsceneID = vars.currentCutsceneID;
	vars.currentCutsceneID = 0UL;
}

isLoading
{
	switch ((int)vars.menuState.Current)
	{
		case 0: //intro splash
		case 1: //main menu
		case 2: //loading from main menu
		case 10: //title splash
		case 11: //loading to menu
		case 16: //fast travel within same area/masked loads
		case 18: //fast travel
		case 19: //credits
			return true;
	}
	return false;
}

exit
{
	vars.menuState = null;
	vars.questCaves.Clear();
	vars.originalHookCode.Clear();
	vars.cutsceneCave = IntPtr.Zero;
	vars.playerPositionCave = IntPtr.Zero;
	vars.playerPosition = null;
	vars.inCutscene = null;
	vars.timelineCave = IntPtr.Zero;
	vars.globalID = null;
	vars.currentCutsceneID = 0UL;
	timer.IsGameTimePaused = true;
}

shutdown
{
	var caves = (Dictionary<string, IntPtr>)vars.questCaves;
	var originals = (Dictionary<IntPtr, byte[]>)vars.originalHookCode;
	if (game == null || game.HasExited || originals.Count == 0)
		return;

	game.Suspend();
	try {
		foreach (var site in originals) {
			if (!game.WriteBytes(site.Key, site.Value))
				throw new InvalidOperationException("Could not restore the inline hook at " + site.Key.ToString("X"));
		}
		foreach (var quest in caves) {
			if (!game.FreeMemory(quest.Value))
				throw new InvalidOperationException("Could not free the " + quest.Key + " cave.");
		}
		originals.Clear();
		caves.Clear();
		game.FreeMemory((IntPtr)vars.cutsceneCave);
		vars.cutsceneCave = IntPtr.Zero;
		game.FreeMemory((IntPtr)vars.playerPositionCave);
		vars.playerPositionCave = IntPtr.Zero;
		vars.playerPosition = null;
		vars.inCutscene = null;
		game.FreeMemory((IntPtr)vars.timelineCave);
		vars.timelineCave = IntPtr.Zero;
		vars.globalID = null;
		vars.cutsceneIDPrinted = false;
	}
	finally {
		game.Resume();
	}
}

/*
	states
		0: null state / intro splash screens
		1: main menu screen
		2: loading from main menu
		3: ingame
		5: in-game menu
		10: photo-sensitivity warning/autosave message/title splash screen
		11: loading to menu
		15: masked load complete
		16: fast travel within same area/masked load
		18: fast travel
		19: credits
*/
