/* hacktv - Analogue video transmitter for the HackRF                    */
/*=======================================================================*/
/* Copyright 2026 Alex L. James                                          */
/* Copyright 2026 Philip Heron <phil@sanslogic.co.uk>                    */
/*                                                                       */
/* This program is free software: you can redistribute it and/or modify  */
/* it under the terms of the GNU General Public License as published by  */
/* the Free Software Foundation, either version 3 of the License, or     */
/* (at your option) any later version.                                   */
/*                                                                       */
/* This program is distributed in the hope that it will be useful,       */
/* but WITHOUT ANY WARRANTY; without even the implied warranty of        */
/* MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the         */
/* GNU General Public License for more details.                          */
/*                                                                       */
/* You should have received a copy of the GNU General Public License     */
/* along with this program.  If not, see <http://www.gnu.org/licenses/>. */

#ifndef _EUROCYPHER_H
#define _EUROCYPHER_H

#include <stdint.h>

/* MAC packet address the ECMs are sent on */
#define EUROCYPHER_ECM_ADDR 640

/* MAC packet address the EMMs are sent on */
#define EUROCYPHER_EMM_ADDR 1

/* Frames between ECM repeats, about half a second */
#define EUROCYPHER_ECM_INTERVAL 12

/* Frames between EMM repeats, about five seconds */
#define EUROCYPHER_EMM_INTERVAL 256*2

/* Cipher clocks of control word derivation done per frame */
#define EUROCYPHER_CLOCKS_PER_FRAME 20000

/* State of the cipher block */
typedef struct {
	
	uint32_t a, b;          /* Shift registers A and B */
	uint8_t  sbox;          /* Registered outputs of S-boxes 1 to 4 */
	uint8_t  fb_a, fb_b;    /* Registered feedback bits of A and B */
	uint8_t  sbox5_fb;      /* S-box 5 feedback into register B */
	uint8_t  poly_sel;      /* Selects register B's polynomial */
	uint8_t  out;           /* Output bit */
	
	uint8_t  shift;         /* Output byte being assembled */
	int      busy;          /* Output byte is not ready yet */
	uint32_t clk;           /* Cipher clocks since the last start */
	uint8_t  bit_clocks;    /* Cipher clocks per output bit */
	
	uint16_t divider;       /* Free running clock divider */
	int      run_pending;   /* A run is waiting for the divider */
	int      running;
	uint16_t counter;       /* 14-bit run counter */
	
} eurocypher_asic_t;

/* A control word derivation, resumable between frames */
typedef struct {
	
	eurocypher_asic_t asic;
	int      phase;
	uint32_t cafcnt;        /* Interval the control word is for */
	uint8_t  seed[4];
	uint8_t  block[8];      /* Intermediate block between the two runs */
	uint8_t  bit_clocks;    /* Cipher clocks per bit of the second run's output */
	uint8_t  cw[2][8];      /* For sound and data, and for the picture */
	uint8_t  chain[4];      /* Seed of the following interval */
	
} eurocypher_job_t;

typedef struct {
	
	int      shown;         /* --showecm header has been printed */
	
	int      conditional;   /* Conditional mode, otherwise free access */
	uint8_t  category;      /* Category the ECMs are addressed to */
	uint8_t  unit[5];       /* Address of the unit the EMM is for, LSB first */
	uint8_t  key_number;    /* Number of the ECM key, 0 in free access mode */
	uint8_t  ecm_key[7];    /* Key the session key in the ECM is encrypted with */
	uint8_t  state;         /* Last key selection byte, binds the session key */
	int      rotate;        /* Each programme gets a new session key */
	uint8_t  session[2][2][8]; /* Both wrapped keys an ECM carries, for even and odd programmes */
	uint8_t  mask[2][8];    /* Keys XORed with the output of the first run, likewise */
	uint8_t  start[2][4];   /* Seeds their first intervals are derived from */
	uint32_t fast_mask;     /* Intervals with none of these bits set use fast reads */
	uint8_t  emm[64];       /* EMM message */
	int      emm_len;       /* 0 if no EMM is sent */
	uint8_t  ecm[44];       /* ECM message, without the fields that change */
	
	uint32_t cafcnt;        /* Interval on air */
	uint8_t  seed[4];       /* ECM seed for it */
	uint8_t  cw[2][8];      /* Control words: sound and data, and the picture */
	uint8_t  chain[4];      /* Seed of the next interval */
	uint64_t iw[2][2];      /* Both packed for the PRBS: the last interval's and the current */
	
	eurocypher_job_t job;   /* Next interval's derivation */
	
	uint8_t  pkt[MAC_PAYLOAD_BYTES];
	
} eurocypher_t;

extern int eurocypher_init(vid_t *s, const char *mode);
extern void eurocypher_next_frame(vid_t *s, int frame);

#endif

