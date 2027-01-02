@ The library from its start, with only what lanes.c changes: the four branches (WORD) and the code (CODE, EXIT).
@   arm-linux-gnueabihf-as -march=armv7-a -o lanes.o lanes.S && arm-linux-gnueabihf-objcopy -O binary lanes.o lanes.bin
@ The bytes at each .org are the ones in lanes.c; tests/check_lanes.py compares them.
        .syntax unified
        .thumb
        .text
lib:
        .set    PARSE, lib + 0x19f88            @ iAP2SessionPacketParseParamListNew
        .set    MAKE, lib + 0x1aa04             @ iAP2SessionPacketMakePacketUsingParamListNew
        .set    GETP, lib + 0x22c3a             @ iAP2ControlRouteManeuverUpdateGetPointer
        .set    LANES, lib + 0x23638            @ iAP2ControlLaneGuidanceInformation
        .set    NEXT, lib + 0x1476a             @ iAP2ControlSessionHandleMsg: the loop over the handlers,
        .set    UNKNOWN, lib + 0x147f2          @ its error for a message without one,
        .set    HANDLED, lib + 0x147fe          @ and its end

        .org    0x147de                         @ cmp r6, #45; bne NEXT
        b.w     hook
        .org    0x22cd0                         @ iAP2ControlLaneInformationGroup
        b.w     cave
        .org    0x232c4                         @ iAP2ControlRouteStartGuidanceUpdate's bl MAKE
        bl      send
        .org    0x23750                         @ iAP2ControlRouteGuidanceManeuverUpdate's bl PARSE
        bl      recv

        .org    0x2e340
cave:
        .include "cave.S"
exit:
        .include "exit.S"
