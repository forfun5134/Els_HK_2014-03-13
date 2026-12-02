/**
 * CX2Main::X2_STATE — game state machine (from x2.exe.h).
 * Each state maps to a CX2State* subclass in the original client.
 */

export const X2_STATE = {
  XS_INVALID: 0x0,
  XS_START_UP: 0x1,
  XS_LOGIN: 0x2,
  XS_JOIN: 0x3,
  XS_LOADING: 0x4,
  XS_SERVER_SELECT: 0x5,
  XS_CREATE_UNIT: 0x6,
  XS_PVP_LOBBY: 0x7,
  XS_PVP_ROOM: 0x8,
  XS_PVP_GAME: 0x9,
  XS_DUNGEON_ROOM: 0xa,
  XS_DUNGEON_GAME: 0xb,
  XS_PVP_RESULT: 0xc,
  XS_DUNGEON_RESULT: 0xd,
  XS_VILLAGE_MAP: 0xe,
  XS_SQUARE_GAME: 0xf,
  XS_TRAINING_SCHOOL: 0x10,
  XS_TRAINING_GAME: 0x11,
  XS_TRAINING_RESULT: 0x12,
  XS_CLASS_CHANGE: 0x13,
  XS_ARCADE_RESULT: 0x14,
  XS_ARCADE_GAME: 0x15,
  XS_ARCADE_LOBBY: 0x16,
  XS_ARCADE_ROOM: 0x17,
  XS_BATTLE_FIELD: 0x18,
  XS_WEDDING_GAME: 0x19,
  XS_END: 0x1a,
} as const;

export type X2State = (typeof X2_STATE)[keyof typeof X2_STATE];

/** Original CX2State subclass per X2_STATE (from x2.exe.h class list). */
export const STATE_CLASS: Record<number, string> = {
  [X2_STATE.XS_START_UP]: "CX2StateStartUp",
  [X2_STATE.XS_LOGIN]: "CX2StateLogin",
  [X2_STATE.XS_JOIN]: "CX2StateJoin",
  [X2_STATE.XS_LOADING]: "CX2StateLoading",
  [X2_STATE.XS_SERVER_SELECT]: "CX2StateServerSelect",
  [X2_STATE.XS_CREATE_UNIT]: "CX2StateCreateUnit",
  [X2_STATE.XS_PVP_LOBBY]: "CX2StatePvPLobby",
  [X2_STATE.XS_PVP_ROOM]: "CX2StatePVPRoom",
  [X2_STATE.XS_PVP_GAME]: "CX2StatePVPGame",
  [X2_STATE.XS_DUNGEON_ROOM]: "CX2StateDungeonRoom",
  [X2_STATE.XS_DUNGEON_GAME]: "CX2StateDungeonGame",
  [X2_STATE.XS_PVP_RESULT]: "CX2StatePVPResult",
  [X2_STATE.XS_DUNGEON_RESULT]: "CX2StateDungeonResult",
  [X2_STATE.XS_VILLAGE_MAP]: "CX2StateField",
  [X2_STATE.XS_SQUARE_GAME]: "CX2StateSquareGame",
  [X2_STATE.XS_TRAINING_SCHOOL]: "CX2StateTrainingSchool",
  [X2_STATE.XS_TRAINING_GAME]: "CX2StateTrainingGame",
  [X2_STATE.XS_TRAINING_RESULT]: "CX2StateTrainingResult",
  [X2_STATE.XS_BATTLE_FIELD]: "CX2StateBattleField",
  [X2_STATE.XS_WEDDING_GAME]: "CX2StateWeddingGame",
};
