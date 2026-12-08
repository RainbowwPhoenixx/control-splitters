/* TODO
	(in ida)
	ptrToMenuState -> state -> state+0x30
	create sig to get it for different game binaries
*/
state("CONTROLResonant", "1.4.2") //2026-10-8 hotfix, exe version 0.564.629.5, exe size 103813120
{
	int state : 0x5A0CC90;
}

state("CONTROLResonant", "1.4.1") //2026-10-2 hotfix, exe version 0.564.478.0, exe size 104734720
{
	int state : 0x5AEDC90;
}

state("CONTROLResonant", "1.4.0") //2026-10-01 update, exe version 0.564.208.5, exe size 104701952
{
	int state : 0x5AE5C90;
}

state("CONTROLResonant", "1.3.3") //day 1 patch, exe version is 0.563.737.9, exe size 103813120
{
	int state : 0x5A18C30;
}

state("CONTROLResonant", "1.3.2") //exe version is 0.563.540.8, exe size 104820736
{
	int state : 0x5B0EC30;
}

init
{
	var module = modules.First();
	var versionInfo = module.FileVersionInfo;
	switch (versionInfo.FileVersion)
	{
		case "0.564.629.5":	version = "1.4.2";	break;
		case "0.564.478.0":	version = "1.4.1";	break;
		case "0.564.208.5":	version = "1.4.0";	break;
		case "0.563.737.9":	version = "1.3.3";	break;
		case "0.563.540.8":	version = "1.3.2";	break;
		default:
			print("UNKNOWN VERSION: " + "FileVersion: " + versionInfo.FileVersion.ToString() + " - ModuleMemorySize: " + module.ModuleMemorySize.ToString());
			break;
	}

	// TODO: create a sig for this
	var questSites = new Dictionary<string, IntPtr> {
		{ "questAdd",	   module.BaseAddress + 0x21E16C8 },
		{ "questRemoved", module.BaseAddress + 0x21E1754 }
	};
	var caves = (Dictionary<string, IntPtr>)vars.questCaves;
	var originals = (Dictionary<IntPtr, byte[]>)vars.originalHookCode;

	game.Suspend();
	try {
		// for quests
		foreach (var quest in questSites) {
			if (caves.ContainsKey(quest.Key)) continue; // init may retry after installing the first hook
			var site = quest.Value;
			var original = game.ReadBytes(site, 12); // lea rdx,[rbp+disp8]; vzeroupper; call rel32
			var resumeAt = site + original.Length;
			var callTarget = resumeAt + BitConverter.ToInt32(original, 8);

			var bytecode = new List<byte>(new byte[8]); // this event's saved RDI
			var codeOffset = bytecode.Count;
			bytecode.AddRange(new byte[] { 0x48, 0x89, 0x7A, 0xF8 }); // mov [rdx-8],rdi
			bytecode.AddRange(original.Take(7)); // replay this site's LEA and VZEROUPPER
			bytecode.AddRange(new byte[] { 0xFF, 0x15, 6, 0, 0, 0 }); // call [rip+6]
			bytecode.AddRange(new byte[] { 0xFF, 0x25, 8, 0, 0, 0 }); // jmp  [rip+8]
			bytecode.AddRange(BitConverter.GetBytes(callTarget.ToInt64()));
			bytecode.AddRange(BitConverter.GetBytes(resumeAt.ToInt64()));

			var cave = game.AllocateMemory(bytecode.Count);
			var caveEntry = cave + codeOffset;
			var entry = new byte[] { 0x48, 0xBA, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xE2 }; // mov rdx,caveEntry; jmp rdx
			BitConverter.GetBytes(caveEntry.ToInt64()).CopyTo(entry, 2);

			if (!game.WriteBytes(cave, bytecode.ToArray()) || !game.WriteBytes(site, entry)) {
				if (game.WriteBytes(site, original))
					game.FreeMemory(cave);
				throw new InvalidOperationException("Could not install the " + quest.Key + " hook.");
			}

			originals.Add(site, original);
			caves.Add(quest.Key, cave);
		}

		// to know whether we are in a cutscene or not
		var cutsceneSite = module.BaseAddress + 0x184A7F8; // TODO: create a sig for this
		var originalCutsceneCode = game.ReadBytes(cutsceneSite, 14);
		var cutsceneResumeAt = cutsceneSite + originalCutsceneCode.Length; // +184A806: original je

		var cutsceneCode = new List<byte>(new byte[8]); // saved R14 at the cave base
		var cutsceneCodeOffset = cutsceneCode.Count;
		cutsceneCode.AddRange(originalCutsceneCode); // vmovsd; mov rcx,[rax+10]; cmp
		cutsceneCode.AddRange(new byte[] {
			0x74, 0x07,								 // je over the store
			0x4C, 0x89, 0x35, 0xE1, 0xFF, 0xFF, 0xFF // mov [rip-31],r14 -> cave base
		});

		var absoluteJump = new byte[] { 0xFF, 0x25, 0, 0, 0, 0 }; // jmp qword ptr [rip]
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

		var timelineSite = module.BaseAddress + 0x1A1BA98; // EDX still holds the slot index here
		var timelineOriginal = game.ReadBytes(timelineSite, 14); // mov r8d,1; mov rcx,rsi; call rel32
		var timelineResume = timelineSite + timelineOriginal.Length;
		var timelineCallTarget = timelineResume + BitConverter.ToInt32(timelineOriginal, 10);

		var timelineCode = new List<byte>(new byte[16]); // EDX at +0, RSI at +8
		var timelineCodeOffset = timelineCode.Count;
		timelineCode.AddRange(new byte[] { 0x89, 0x15, 0xEA, 0xFF, 0xFF, 0xFF });		// mov [rip-22],edx
		timelineCode.AddRange(new byte[] { 0x48, 0x89, 0x35, 0xEB, 0xFF, 0xFF, 0xFF }); // mov [rip-21],rsi
		timelineCode.AddRange(timelineOriginal.Take(9));
		timelineCode.AddRange(new byte[] { 0xFF, 0x15, 6, 0, 0, 0 }); // replay original call
		timelineCode.AddRange(new byte[] { 0xFF, 0x25, 8, 0, 0, 0 }); // jump back after call
		timelineCode.AddRange(BitConverter.GetBytes(timelineCallTarget.ToInt64()));
		timelineCode.AddRange(BitConverter.GetBytes(timelineResume.ToInt64()));

		var timelineCave = game.AllocateMemory(timelineCode.Count);
		var timelineEntry = new List<byte>(absoluteJump);
		timelineEntry.AddRange(BitConverter.GetBytes((timelineCave + timelineCodeOffset).ToInt64()));
		game.WriteBytes(timelineCave, timelineCode.ToArray());
		game.WriteBytes(timelineSite, timelineEntry.ToArray());
		originals.Add(timelineSite, timelineOriginal);
		vars.timelineCave = timelineCave;
	} finally {
		game.Resume();
	}
}

startup
{
	vars.questCaves = new Dictionary<string, IntPtr>();
	vars.originalHookCode = new Dictionary<IntPtr, byte[]>();
	vars.cutsceneCave = IntPtr.Zero;
	vars.cutsceneBase = IntPtr.Zero;
	vars.inCutscene = false;
	vars.timelineCave = IntPtr.Zero;
	vars.timelineEdx = 0u;
	vars.timelineRsi = IntPtr.Zero;
	vars.globalID = null;
	vars.cutsceneIDPrinted = false;
}

update
{
	var timelineCave = (IntPtr)vars.timelineCave;
	vars.timelineEdx = game.ReadValue<uint>(timelineCave);
	vars.timelineRsi = game.ReadPointer(timelineCave + 8);

	var cutsceneBase = game.ReadPointer((IntPtr)vars.cutsceneCave);
	vars.cutsceneBase = cutsceneBase;
	bool wasInCutscene = vars.inCutscene;
	vars.inCutscene = game.ReadValue<byte>(cutsceneBase + 0x01) == 1;

	ulong? globalID = null;
	if (vars.inCutscene) 
	{
		var rsi = (IntPtr)vars.timelineRsi;
		if (rsi != IntPtr.Zero) 
		{
			var context = game.ReadPointer(rsi + 0x78);
			var world = game.ReadPointer(context);
			var locations = game.ReadPointer(world + 0x58530);
			uint slotIndex = vars.timelineEdx;
			var locationAddress = new IntPtr(locations.ToInt64() + 8L * slotIndex);

			ulong location;
			if (game.ReadValue<ulong>(locationAddress, out location)) 
			{
				int group = (ushort)location;
				long row = (long)(location >> 32);
				if (group != 0xFFFF) 
				{
					var descriptor = world + 0x20 * (group + 0xC22);
					var keys = game.ReadPointer(descriptor + 0x10);
					uint count = game.ReadValue<uint>(descriptor + 0x24);
					for (long i = 0; i < count; i++) 
					{
						var keyAddress = new IntPtr(keys.ToInt64() + 4L * i);
						if (game.ReadValue<uint>(keyAddress) != 0x58372DC9u) 
							continue;

						var offsets = game.ReadPointer(world + 0x18458 + 0x20 * group);
						var offsetAddress = new IntPtr(offsets.ToInt64() + 4L * i);
						uint columnOffset;
						if (!game.ReadValue<uint>(offsetAddress, out columnOffset)) 
							break;

						var groupData = game.ReadPointer(world + 0x50 + 8 * group);
						var idAddress = new IntPtr(groupData.ToInt64() + columnOffset + 8L * row);
						ulong value;

						if (game.ReadValue<ulong>(idAddress, out value))
							globalID = value;

						break;
					}
				}
			}
		}

		if (globalID.HasValue && !vars.cutsceneIDPrinted) {
			print("cutscene: " + globalID.Value + " is playing");
			vars.printedCutsceneID = globalID.Value;
			vars.cutsceneIDPrinted = true;
		}
	} else if (wasInCutscene) {
		if (vars.cutsceneIDPrinted)
			print("cutscene: " + vars.printedCutsceneID + " finished playing");
		else
			print("cutscene finished playing");
		vars.cutsceneIDPrinted = false;
	}
	vars.globalID = globalID;

	foreach (var quest in (Dictionary<string, IntPtr>)vars.questCaves) {
		var savedRdi = game.ReadPointer(quest.Value);
		if (savedRdi == IntPtr.Zero) continue;

		var questName = game.ReadString(savedRdi + 0x10, ReadStringType.UTF8, 256);
		print(quest.Key + ": " + questName);
		game.WriteValue<long>(quest.Value, 0L);
	}

	if (current.state != old.state) {
		print("current state: " + current.state.ToString());
	}
}

start
{
	return (current.state == 3 && old.state == 2);
}

split
{
	if (current.state != old.state) {
		if (current.state == 19) {
			return (old.state != 0 && old.state != 1); //split on credits to end for now
		}
	}
	return false;
}

isLoading
{
	switch ((Int64)current.state)
	{
		case 0: //intro splash
		case 1: //main menu
		case 2: //loading from main menu
		case 10: //title splash
		case 11: //loading to menu
		//case 15: //main menu after credits
		case 18: //fast travel
		case 19: //credits
			return true;
	}
	return false;
}

exit
{
	vars.questCaves.Clear();
	vars.originalHookCode.Clear();
	vars.cutsceneCave = IntPtr.Zero;
	vars.cutsceneBase = IntPtr.Zero;
	vars.inCutscene = false;
	vars.timelineCave = IntPtr.Zero;
	vars.timelineEdx = 0u;
	vars.timelineRsi = IntPtr.Zero;
	vars.globalID = null;
	vars.cutsceneIDPrinted = false;
	timer.IsGameTimePaused = true;
}

shutdown
{
	var caves = (Dictionary<string, IntPtr>)vars.questCaves;
	var originals = (Dictionary<IntPtr, byte[]>)vars.originalHookCode;
	if (game == null || game.HasExited || originals.Count == 0) return;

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
		vars.cutsceneBase = IntPtr.Zero;
		vars.inCutscene = false;
		game.FreeMemory((IntPtr)vars.timelineCave);
		vars.timelineCave = IntPtr.Zero;
		vars.timelineEdx = 0u;
		vars.timelineRsi = IntPtr.Zero;
		vars.globalID = null;
		vars.cutsceneIDPrinted = false;
	} finally {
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
		15: main menu after credits?
		18: fast travel
		19: credits
*/
