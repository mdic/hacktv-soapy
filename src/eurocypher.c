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

/* -=- BSB Eurocypher -=- */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <ctype.h>

#include "video.h"
#include "mac.h"
#include "eurocypher.h"

/* Feedback polynomials of the two shift registers */
#define POLY_A     0x100D4E63
#define POLY_B     0x04C11DB7
#define POLY_B_ALT 0x0FC22F87

/* Truth tables of the 6-input S-boxes */
#define SBOX_1     0xDE21F58480BF0B76ULL
#define SBOX_2     0x4E8D36B867946279ULL
#define SBOX_3     0xD089BE5A3DCB5027ULL
#define SBOX_4     0xC731CE5272B806CFULL
#define SBOX_5_OUT 0xBF7CC80120916E7FULL
#define SBOX_5_FB  0x89F16F487662067EULL

#define SLOW_BIT       62    /* Cipher clocks per output bit */
#define FAST_BIT       2     /* The same for a fast read */
#define RUN_TICK       264   /* Cipher clocks per run counter step */
#define RUN_END        0xFF  /* Run counter value that ends a run */
#define FIRST_RUN_MODE 0x04  /* Run counter start value of the first run */

/* ECM flags: a control word can be derived for this and all later intervals */
#define ECM_FLAGS 0xE0

/* Packet types */
#define PT_UNIT      0x00    /* Addressed to one unit */
#define PT_BROADCAST 0x3F
#define PT_CATEGORY  0xC7    /* Addressed to a category of units */

/* Data bytes in a Golay protected packet */
#define PACKET_DATA 45

/* Category the ECMs are addressed to, unless one is given on the command line */
#define CATEGORY 0xEC

/* A parameter the unit holds alongside its keys */
#define UNIT_PARAM 0xEC

/* Number of the ECM key, unless one is given on the command line */
#define KEY_NUMBER 0x01

/* Message type of an EMM that delivers a key */
#define EMM_TYPE 0xFE

/* Unit key the EMM uses: 0xC0 for key 0, 0xC5 for key 1, 0xCA for key 2, 0xCF for key 3 */
#define EMM_UNIT_KEY 0xCF

/* EMM fields, in the order the receiver hands them to its security processor */
enum {
	EMM_CTRL     = 0,    /* Fields the unit is to store, and the kind of key */
	EMM_DATA     = 1,    /* Encrypted ECM key and its number, 8 bytes */
	EMM_PARAM    = 9,    /* 5 bytes, not sent: the unit uses the ones it holds */
	EMM_SELECT   = 14,   /* Selects the unit keys, 3 bytes */
	EMM_UNIT     = 17,   /* 6 bytes */
	EMM_CATEGORY = 23,
	EMM_SHARED   = 24,   /* Shared address and key, 11 bytes, not sent or used */
	EMM_HELD     = 35,   /* 7 bytes the receiver adds, zero for this EMM */
	EMM_PERM     = 42,   /* Permissions, 64 bytes */
	EMM_TAG      = 106,
	EMM_FIELDS   = 107,
};

/* Parameters of an ECM captured from a receiver */
enum {
	CAP_CATEGORY   = 0,
	CAP_KEY_NUMBER = 1,
	CAP_OPTIONS    = 2,
	CAP_PERM       = 3,  /* 2 bytes */
	CAP_MODE       = 5,
	CAP_TIERS      = 6,  /* 8 bytes */
	CAP_KEY        = 14, /* The two encrypted session keys, 8 bytes each */
	CAP_BYTES      = 30,
};

/* ECM fields in conditional mode */
enum {
	ECM_LEN          = 0,
	ECM_PROGRAMME    = 1,
	ECM_KEY_NUMBER   = 2,
	ECM_WINDOW       = 3,  /* Programme length in intervals */
	ECM_END          = 6,  /* Interval the programme ends in, and the seed's parity */
	ECM_OPTIONS      = 9,
	ECM_PERM         = 10, /* Permissions the unit must and must not hold */
	ECM_SESSION_KEY  = 12, /* Session key encrypted with the ECM key, 8 bytes */
	ECM_SESSION_KEY2 = 20, /* The same, for a unit already holding the next ECM key */
	ECM_MODE         = 28,
	ECM_RATING       = 29,
	ECM_TIERS        = 30, /* 8 bytes */
	ECM_SEED         = 38,
	ECM_CRC          = 42,
	ECM_BYTES        = 44,
};

enum {
	JOB_IDLE,
	JOB_FIRST_RUN,
	JOB_SECOND_RUN,
	JOB_DONE,
};

/* Bit positions exchanged by each round of the shuffle */
static const uint8_t _shuffle_bit[32] = {
	 8, 16, 22, 30, 12, 27,  1, 17,
	23, 15, 29,  5, 25, 19,  9,  0,
	 7, 13, 24,  2,  3, 28, 10, 18,
	31, 11, 21,  6,  4, 26, 14, 20,
};

/* Run counter start value of the second run, selected by the first seed byte */
static const uint8_t _lut[128] = {
	0x0C, 0x9F, 0xE9, 0x0B, 0xA7, 0xF5, 0x50, 0xBC,
	0xB9, 0x78, 0x25, 0xFC, 0x5E, 0x6D, 0x7A, 0xB3,
	0x76, 0xD9, 0x56, 0xEB, 0x06, 0xCF, 0xA5, 0xA6,
	0x2A, 0x59, 0x81, 0xD2, 0xB4, 0x55, 0xC8, 0x99,
	0xC6, 0xBA, 0xAA, 0xC3, 0x6A, 0xB6, 0x03, 0x8B,
	0x84, 0x40, 0xD0, 0xB8, 0x1C, 0x3A, 0x41, 0x7E,
	0x3E, 0xA3, 0x09, 0xAC, 0xBE, 0x9D, 0x68, 0x69,
	0xD4, 0x0D, 0x47, 0xA0, 0x7F, 0x07, 0x98, 0x5D,
	0x91, 0x85, 0x6E, 0x90, 0x33, 0x80, 0xBB, 0x51,
	0x4C, 0xEE, 0x9E, 0x82, 0xCE, 0xE5, 0xF1, 0x42,
	0xED, 0x67, 0xC0, 0x70, 0x8C, 0x5F, 0x2D, 0x2E,
	0xA1, 0xC7, 0xFA, 0x62, 0x43, 0xBF, 0x5B, 0x18,
	0x58, 0x4F, 0x3B, 0x57, 0xE4, 0x46, 0x88, 0x05,
	0xFE, 0xB0, 0x60, 0x4B, 0x9C, 0xA9, 0xB1, 0xF2,
	0xAE, 0x2C, 0x8F, 0x3D, 0x54, 0x22, 0xDD, 0xE0,
	0x63, 0x93, 0xB7, 0x27, 0xF4, 0x8D, 0x16, 0xC9,
};

/* Position in the key that each round of the block cipher starts from */
static const uint8_t _round_key[24] = {
	1, 6, 2, 5, 1, 4, 0, 3,
	6, 4, 0, 2, 1, 0, 2, 5,
	1, 3, 4, 3, 6, 5, 5, 2,
};

/* Run counter start value of each round, 0 for a plain read */
static const uint8_t _round_mode[24] = {
	0xE1, 0x04, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x04, 0xE1,
};

typedef struct {
	uint8_t id[4];          /* Low 32 bits of the unit address, LSB first */
	uint8_t keys[4][7];
} _unit_t;

static const _unit_t _units[] = {
	{ { 0x5D, 0x64, 0x19, 0xE0 }, {
		{ 0x9A, 0x39, 0x49, 0x5A, 0x80, 0x40, 0xB3 },
		{ 0x12, 0x71, 0xAF, 0x1E, 0x3D, 0x85, 0x05 },
		{ 0x58, 0xD5, 0x9A, 0xE0, 0x7E, 0xCE, 0xC5 },
		{ 0xFF, 0xAE, 0xDA, 0x58, 0xC8, 0x07, 0x3B },
	} },
	{ { 0x1D, 0x0A, 0x18, 0xE0 }, {
		{ 0xF5, 0x90, 0xF9, 0x24, 0xEC, 0x2D, 0xA0 },
		{ 0x90, 0xA9, 0x82, 0xBE, 0x1A, 0x2F, 0xD6 },
		{ 0xA9, 0xA7, 0x02, 0xCE, 0x15, 0xB6, 0x20 },
		{ 0xEB, 0x2B, 0x48, 0xEE, 0x35, 0x86, 0xE0 },
	} },
};

/* The ECM key, fixed so a unit that has it needs no further EMM */
static const uint8_t _ecm_key[7] = {
	0x45, 0x43, 0x4D, 0x20, 0x4B, 0x45, 0x59,
};

static const uint8_t _emm_fields[EMM_PERM + 1] = {
	0x16,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00,
	EMM_UNIT_KEY, 0xC1, 0xC2,
	0xD0, 0xD1, 0xD2, 0xD3, 0xD4, 0x00,
	CATEGORY,
	0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x02,
};

/* ECM fields that do not change */
static const uint8_t _ecm_fields[ECM_BYTES] = {
	[ECM_LEN]     = ECM_BYTES,
	[ECM_OPTIONS] = 0x80,
	[ECM_PERM]    = 0x01, 0x00,
	[ECM_MODE]    = 0x81,
	[ECM_TIERS]   = 0x0F,
};

/* Free access key, XORed with the first run's output. The last byte is the XOR of the rest */
static const uint8_t _free_access_mask[8] = {
	0x41, 'T', 'u', 'r', 'i', 'n', 'g', 0x72,
};

static inline uint8_t _bit(uint32_t v, uint8_t n)
{
	return((v >> n) & 1);
}

/* Look up one bit of a 6-input S-box */
static inline uint8_t _lookup(uint64_t table, uint8_t i0, uint8_t i1, uint8_t i2, uint8_t i3, uint8_t i4, uint8_t i5)
{
	return((table >> (i0 | i1 << 1 | i2 << 2 | i3 << 3 | i4 << 4 | i5 << 5)) & 1);
}

/* Return y if sel is set, otherwise z. Kept branch free for speed */
static inline uint8_t _mux(uint8_t sel, uint8_t y, uint8_t z)
{
	return(z ^ ((z ^ y) & (0u - sel)));
}

/* Feedback mask of a polynomial for a right shifting register */
static inline uint32_t _galois(uint32_t poly)
{
	return((poly >> 1) | 0x80000000);
}

/* Reverse the bits of a byte */
static uint8_t _rev(uint8_t v)
{
	v = (v >> 4) | (v << 4);
	v = ((v & 0xCC) >> 2) | ((v & 0x33) << 2);
	v = ((v & 0xAA) >> 1) | ((v & 0x55) << 1);
	
	return(v);
}

/* Advance the cipher by one clock */
static void _cipher_clock(eurocypher_asic_t *g)
{
	uint32_t a = g->a;
	uint32_t b = g->b;
	uint8_t q = g->sbox;
	uint8_t s1, s2, s3, s4, s5_out, s5_fb;
	uint8_t fb_a, fb_b;
	
	s1 = _lookup(SBOX_1,
		_bit(b, 10), _mux(_bit(a, 15), _bit(b, 24), _bit(b, 4)),
		_bit(b, 17), _bit(a, 7),
		_mux(_bit(b, 26), _bit(a, 17), _bit(a, 13)), _bit(a, 27)
	);
	
	s2 = _lookup(SBOX_2,
		_bit(b, 30), _mux(_bit(a, 9), _bit(b, 7), _bit(b, 15)),
		_bit(b, 20), _bit(a, 1),
		_mux(_bit(b, 11), _bit(a, 18), _bit(a, 22)), _bit(a, 30)
	);
	
	s3 = _lookup(SBOX_3,
		_bit(b, 8), _mux(_bit(a, 3), _bit(b, 27), _bit(b, 18)),
		_bit(b, 23), _bit(a, 20),
		_mux(_bit(b, 5), _bit(a, 28), _bit(a, 14)), _bit(a, 10)
	);
	
	s4 = _lookup(SBOX_4,
		_bit(b, 21), _mux(_bit(a, 29), _bit(b, 12), _bit(b, 28)),
		_bit(b, 6), _bit(a, 11),
		_mux(_bit(b, 1), _bit(a, 25), _bit(a, 4)), _bit(a, 16)
	);
	
	/* S-box 5 works on the results of the previous clock */
	s5_out = _lookup(SBOX_5_OUT,
		g->fb_b, _bit(q, 3), _bit(q, 2), _bit(q, 1), _bit(q, 0), g->fb_a
	);
	
	s5_fb = _lookup(SBOX_5_FB,
		g->fb_b, _bit(q, 3), _bit(q, 2), _bit(q, 1), _bit(q, 0), g->fb_a
	);
	
	fb_a = a & 1;
	fb_b = (b & 1) ^ g->sbox5_fb;
	
	g->a = (a >> 1) ^ (fb_a ? _galois(POLY_A) : 0);
	g->b = (b >> 1) ^ (fb_b ? _galois(g->poly_sel ? POLY_B_ALT : POLY_B) : 0);
	
	/* The polynomial select follows the output bit on even clocks */
	if((g->clk & 1) == 0)
	{
		g->poly_sel = g->out;
	}
	
	g->fb_a = fb_a;
	g->fb_b = fb_b;
	g->sbox = s1 | s2 << 1 | s3 << 2 | s4 << 3;
	g->sbox5_fb = s5_fb;
	g->out = s5_out;
}

/* Next state of the 14-bit run counter */
static uint16_t _run_counter_next(uint16_t v)
{
	uint8_t b12 = _bit(v, 12);
	uint16_t n;
	
	n  = (1 ^ b12);
	n |= (1 ^ b12 ^ _bit(v, 0)) << 1;
	n |= ((v >> 1) & 0x0F) << 2;
	n |= (1 ^ b12 ^ _bit(v, 5)) << 6;
	n |= _bit(v, 6) << 7;
	n |= (1 ^ _bit(v, 7)) << 8;
	n |= _bit(v, 10) << 9;
	n |= (1 ^ b12 ^ _bit(v, 13)) << 10;
	n |= _bit(v, 9) << 11;
	n |= _bit(v, 11) << 12;
	n |= _bit(v, 8) << 13;
	
	return(n);
}

/* Advance the cipher block by one clock, unless an output byte is waiting to be read */
static void _asic_clock(eurocypher_asic_t *g)
{
	int tick = (g->divider == 0);
	
	if(++g->divider == RUN_TICK)
	{
		g->divider = 0;
	}
	
	/* A run starts on the next tick of the divider */
	if(g->run_pending && tick)
	{
		g->run_pending = 0;
		g->running = 1;
		g->busy = 1;
		g->clk = 0;
		g->bit_clocks = SLOW_BIT;
	}
	
	if(!g->busy)
	{
		return;
	}
	
	if(g->running && g->clk % RUN_TICK == 0)
	{
		g->counter = _run_counter_next(g->counter);
		
		if(g->counter == RUN_END)
		{
			g->running = 0;
		}
	}
	
	if((g->clk + 1) % g->bit_clocks == 0)
	{
		g->shift = (g->shift << 1) | g->out;
	}
	
	_cipher_clock(g);
	g->clk++;
	
	/* A run ends on the byte boundary after the counter expires */
	if(g->clk % (8 * g->bit_clocks) == 0 && !g->running)
	{
		g->busy = 0;
	}
}

/* Load the two shift registers and reset the rest of the cipher */
static void _asic_load(eurocypher_asic_t *g, const uint8_t data[8])
{
	g->a = data[0] | data[1] << 8 | data[2] << 16 | (uint32_t) data[3] << 24;
	g->b = data[4] | data[5] << 8 | data[6] << 16 | (uint32_t) data[7] << 24;
	g->sbox = g->fb_a = g->fb_b = g->sbox5_fb = g->poly_sel = g->out = 0;
}

/* Start a run with the run counter loaded with mode */
static void _asic_start_run(eurocypher_asic_t *g, uint8_t mode)
{
	int i;
	
	g->counter = mode;
	
	if(g->counter != RUN_END)
	{
		g->run_pending = 1;
	}
	
	for(i = 0; i < RUN_TICK; i++)
	{
		_asic_clock(g);
	}
}

/* Clock the block for budget clocks, 0 for no limit. Returns 1 if a byte is ready */
static int _asic_wait(eurocypher_asic_t *g, uint32_t budget)
{
	if(budget == 0)
	{
		while(g->busy) _asic_clock(g);
		
		return(1);
	}
	
	while(g->busy && budget--) _asic_clock(g);
	
	return(!g->busy);
}

/* Read the next output byte, and start the following one at bit_clocks per bit */
static uint8_t _asic_read(eurocypher_asic_t *g, uint8_t bit_clocks)
{
	uint8_t v;
	
	_asic_wait(g, 0);
	
	v = g->shift;
	
	g->busy = 1;
	g->clk = 0;
	g->bit_clocks = bit_clocks;
	
	return(v);
}

static uint8_t _asic_read_byte(eurocypher_asic_t *g)
{
	return(_asic_read(g, SLOW_BIT));
}

/* Exchange two bits of a 32-bit field held as four bytes */
static void _swp(uint8_t f[4], uint8_t a, uint8_t b)
{
	uint8_t x = ((f[a >> 3] >> (a & 7)) ^ (f[b >> 3] >> (b & 7))) & 1;
	
	f[a >> 3] ^= x << (a & 7);
	f[b >> 3] ^= x << (b & 7);
}

/* Shuffle a 32-bit field: swap fixed bits with ones the cipher output chooses */
static void _shuffle(eurocypher_asic_t *g, uint8_t f[4])
{
	int i;
	
	for(i = 0; i < 32; i++)
	{
		uint8_t k = _asic_read_byte(g) & 0x1F;
		
		_swp(f, _shuffle_bit[i], _shuffle_bit[k]);
	}
}

/* Fill a buffer with random bytes. vid_init() seeds the PRNG */
static void _random(uint8_t *out, int len)
{
	int i;
	
	for(i = 0; i < len; i++)
	{
		out[i] = rand() & 0xFF;
	}
}

static void _xor(uint8_t *out, const uint8_t *a, const uint8_t *b, int len)
{
	while(len--) out[len] = a[len] ^ b[len];
}

/* Write a 20-bit count, LSByte first */
static void _put20(uint8_t *out, uint32_t v)
{
	out[0] = (v >>  0) & 0xFF;
	out[1] = (v >>  8) & 0xFF;
	out[2] = (v >> 16) & 0x0F;
}

/* One round of the block cipher: the output byte for seven block bytes and the key */
static uint8_t _round(eurocypher_asic_t *g, const uint8_t d[8], const uint8_t k[7], int r)
{
	uint8_t in[8];
	uint16_t sum;
	int i;
	
	/* Add the key to the block, rotated differently each round */
	for(sum = 0, i = 0; i < 7; i++)
	{
		sum = k[i] + d[6 - i] + (sum >> 8);
		in[(_round_key[r] + i + 1) % 7] = sum & 0xFF;
	}
	
	in[(_round_key[r] + 1) % 7] += sum >> 8;
	
	for(in[7] = 0, i = 0; i < 7; i++)
	{
		in[7] ^= in[i];
	}
	
	_asic_wait(g, 0);
	_asic_load(g, in);
	
	if(_round_mode[r])
	{
		_asic_start_run(g, _round_mode[r]);
	}
	else
	{
		_asic_read_byte(g);
	}
	
	return(_asic_read_byte(g));
}

/* Decrypt an 8-byte block in place with a 7-byte key */
static void _decrypt(eurocypher_asic_t *g, uint8_t d[8], const uint8_t k[7])
{
	uint8_t fb;
	int r;
	
	for(r = 23; r >= 0; r--)
	{
		/* The output byte is fed back into the block */
		fb = _round(g, d, k, r) ^ d[7];
		memmove(&d[1], &d[0], 7);
		d[0] = fb;
	}
}

/* Encrypt an 8-byte block in place with a 7-byte key */
static void _encrypt(eurocypher_asic_t *g, uint8_t d[8], const uint8_t k[7])
{
	uint8_t fb;
	int r;
	
	for(r = 0; r < 24; r++)
	{
		fb = d[0];
		memmove(&d[0], &d[1], 7);
		d[7] = _round(g, d, k, r) ^ fb;
	}
}

/* Mix an 8-byte block in place with a 7-byte key */
static void _permute(uint8_t d[8], const uint8_t k[7])
{
	uint8_t v, t;
	int n, h;
	
	for(n = 0x6F; n >= 0; n--)
	{
		h = n >> 1;
		
		if(n & 1)
		{
			v = d[(h + 1) & 7] ^ d[(h - 1) & 7];
		}
		else
		{
			v  = (d[(h + 1) & 7] << 4) | (d[h & 7] >> 4);
			v ^= (d[(h - 1) & 7] << 4) | (d[(h - 2) & 7] >> 4);
		}
		
		v ^= k[(0x6F - n) % 7];
		t = _lut[v & 0x7F];
		
		if(n & 1)
		{
			d[h & 7] ^= (v & 0x80 ? t & 0xF0 : t << 4);
		}
		else
		{
			d[h & 7] ^= (v & 0x80 ? t >> 4 : t & 0x0F);
		}
	}
}

/* out = in decrypted with the key, XORed with in */
static void _mix(eurocypher_asic_t *g, uint8_t out[8], const uint8_t in[8], const uint8_t k[7])
{
	uint8_t d[8];
	
	memcpy(d, in, 8);
	_decrypt(g, d, k);
	_xor(out, d, in, 8);
}

/* Key fields of each EMM step, and their lengths, in the order the unit undoes them last */
static const uint8_t _emm_step[7][2] = {
	{ EMM_HELD, 7 }, { EMM_UNIT, 5 }, { EMM_PERM, 4 },
	{ EMM_PERM + 12, 7 }, { EMM_PERM + 27, 7 }, { EMM_PERM + 42, 7 }, { EMM_PERM + 57, 7 },
};

/* Work out the EMM data block that a unit decrypts to the ECM key and its number */
static void _emm_seal(eurocypher_asic_t *g, const _unit_t *u, uint8_t *f, const uint8_t ecm_key[7])
{
	const uint8_t *keys[2] = { u->keys[f[EMM_SELECT] & 3], u->keys[(f[EMM_SELECT] >> 2) & 3] };
	const uint8_t *unit = u->id;
	uint8_t id[8], d[8], e[8], k[8], bind[8];
	int i;
	
	/* The unit's address and parameter, and the key selection */
	memcpy(&id[0], unit, 4);
	id[4] = UNIT_PARAM;
	memcpy(&id[5], &f[EMM_SELECT], 3);
	
	/* Derive a key for this EMM from the two selected unit keys */
	memcpy(d, id, 8);
	
	for(i = 0; i < 2; i++)
	{
		memcpy(k, id, 8);
		_permute(k, keys[i]);
		_mix(g, d, d, k);
	}
	
	_permute(d, keys[0]);
	
	/* The key number and the category take the place of a shared address */
	memset(e, 0, 8);
	e[0] = f[EMM_TAG];
	e[1] = f[EMM_CATEGORY];
	memcpy(&e[5], &f[EMM_SELECT], 3);
	_permute(e, d);
	
	/* The fields the unit binds the key to */
	bind[0] = f[EMM_CTRL];
	bind[1] = f[EMM_UNIT + 5];
	memcpy(&bind[2], &f[EMM_PARAM], 5);
	bind[7] = f[EMM_CATEGORY];
	
	/* Start from the ECM key and its number, and work back through the unit's steps */
	memcpy(d, ecm_key, 7);
	d[7] = f[EMM_TAG];
	_xor(d, d, unit, 4);
	
	for(i = 0; i < 7; i++)
	{
		/* The third step binds the fields, the later ones chain in the permissions */
		if(i >= 2) _xor(d, d, i == 2 ? bind : &f[_emm_step[i][0] - 8], 8);
		
		memcpy(k, e, 7);
		_xor(k, k, &f[_emm_step[i][0]], _emm_step[i][1]);
		_encrypt(g, d, k);
	}
	
	memcpy(&f[EMM_DATA], d, 8);
}

#define PROGRAMME_INTERVALS 703

/* Each programme has its own session key, and a unit starts a programme one interval before the last one's end */
#define SESSION_SLOT(cafcnt) ((((cafcnt) + 1) / PROGRAMME_INTERVALS) & 1)

/* Decrypt a session key as sent in an ECM, and bind it to the ECM's conditions and tiers */
static void _session_key(eurocypher_asic_t *g, const eurocypher_t *e, const uint8_t wrapped[8], uint8_t key[7])
{
	const uint8_t *ecm = e->ecm;
	uint8_t d[8], p[8];
	
	memcpy(d, wrapped, 8);
	_decrypt(g, d, e->ecm_key);
	
	memset(p, 0, 8);
	memcpy(&p[0], &ecm[ECM_PERM], 2);
	p[2] = ecm[ECM_OPTIONS];
	p[5] = e->category;
	p[6] = ecm[ECM_KEY_NUMBER];
	p[7] = (e->state - 1) | 1;
	
	_mix(g, d, p, d);
	_mix(g, d, &ecm[ECM_TIERS], d);
	memcpy(key, d, 7);
}

/* Pick a new session key for one of the two programmes, and derive its control word mask */
static void _new_session_key(eurocypher_t *e, int slot)
{
	eurocypher_asic_t g;
	uint8_t *mask = e->mask[slot];
	int i;
	
	memset(&g, 0, sizeof(eurocypher_asic_t));
	
	/* Any block decrypts to some session key, so random ones will do */
	_random(e->session[slot][0], 8);
	_random(e->session[slot][1], 8);
	
	/* A unit starts a programme from the seed in the ECM it was sent ahead */
	_random(e->start[slot], 4);
	
	/* The session key takes the place of the free access mask */
	_session_key(&g, e, e->session[slot][0], mask);
	
	for(mask[7] = 0, i = 0; i < 7; i++)
	{
		mask[7] ^= mask[i];
	}
}

/* Begin deriving the control word for an interval */
static void _job_start(eurocypher_t *e, const uint8_t seed[4], uint32_t cafcnt)
{
	eurocypher_job_t *j = &e->job;
	uint8_t data[8];
	
	/* Copy the seed first, it may point into the job being reset */
	memcpy(data, seed, 4);
	_put20(&data[4], cafcnt);
	data[7] = e->key_number;
	
	memset(j, 0, sizeof(eurocypher_job_t));
	memcpy(j->seed, data, 4);
	j->cafcnt = cafcnt;
	
	/* First run: the seed, the frame count and the key number */
	_asic_load(&j->asic, data);
	_asic_start_run(&j->asic, FIRST_RUN_MODE);
	
	j->phase = JOB_FIRST_RUN;
}

/* Continue a derivation for budget cipher clocks, 0 for no limit. Returns 1 when done */
static int _job_step(eurocypher_t *e, uint32_t budget)
{
	eurocypher_job_t *j = &e->job;
	eurocypher_asic_t *g = &j->asic;
	int i, w;
	
	if(j->phase == JOB_FIRST_RUN)
	{
		if(!_asic_wait(g, budget))
		{
			return(0);
		}
		
		/* Mask and shuffle the output of the first run */
		for(i = 0; i < 8; i++)
		{
			j->block[i] = _asic_read_byte(g) ^ e->mask[SESSION_SLOT(j->cafcnt)][i];
		}
		
		_shuffle(g, &j->block[0]);
		_shuffle(g, &j->block[4]);
		
		/* Second run: the shuffled block */
		_asic_wait(g, 0);
		_asic_load(g, j->block);
		
		if(e->conditional && (j->cafcnt & e->fast_mask) == 0)
		{
			/* No run, and the first two bytes read are not used */
			j->bit_clocks = FAST_BIT;
			_asic_read(g, FAST_BIT);
			_asic_read(g, FAST_BIT);
		}
		else
		{
			j->bit_clocks = SLOW_BIT;
			_asic_start_run(g, _lut[j->seed[0] & 0x7F]);
		}
		
		j->phase = JOB_SECOND_RUN;
	}
	
	if(j->phase == JOB_SECOND_RUN)
	{
		if(!_asic_wait(g, budget))
		{
			return(0);
		}
		
		/* The output is the next interval's seed, then the control words */
		for(i = 0; i < 4; i++)
		{
			j->chain[i] = _asic_read(g, j->bit_clocks);
		}
		
		/* A conditional receiver is given a second word, for the picture */
		for(w = 0; w < 2; w++)
		{
			for(i = 0; i < 8; i++)
			{
				j->cw[w][i] = (w && !e->conditional ? j->cw[0][i] : _asic_read(g, j->bit_clocks));
			}
			
			j->cw[w][7] &= 0x0F;
		}
		
		j->phase = JOB_DONE;
	}
	
	return(j->phase == JOB_DONE);
}

/* Pack a control word for the MAC PRBS: LSByte first, the bits of each byte reversed */
static uint64_t _cw_to_iw(const uint8_t cw[8])
{
	uint64_t iw = 0;
	int i;
	
	for(i = 0; i < 7; i++)
	{
		iw |= (uint64_t) _rev(cw[i]) << (i * 8);
	}
	
	/* The last byte holds only four bits */
	iw |= (uint64_t) (_rev(cw[7] & 0x0F) >> 4) << 56;
	
	return(iw);
}

/* CRC-16/KERMIT */
static uint16_t _crc16(const uint8_t *data, int len)
{
	uint16_t crc = 0x0000;
	int i, b;
	
	for(i = 0; i < len; i++)
	{
		crc ^= data[i];
		
		for(b = 0; b < 8; b++)
		{
			crc = (crc & 1) ? (crc >> 1) ^ 0x8408 : crc >> 1;
		}
	}
	
	return(crc);
}

/* Append the CRC to a message of len bytes */
static void _add_crc(uint8_t *msg, int len)
{
	uint16_t crc = _crc16(msg, len);
	
	msg[len + 0] = (crc >> 0) & 0xFF;
	msg[len + 1] = (crc >> 8) & 0xFF;
}

/* Send the free access ECM for the current interval */
static void _send_ecm_free(vid_t *s)
{
	eurocypher_t *e = &s->mac.ei;
	uint8_t *pkt = e->pkt;
	
	memset(pkt, 0, MAC_PAYLOAD_BYTES);
	
	pkt[0] = PT_BROADCAST;
	pkt[1] = 0x0B;                                       /* Length, including this byte */
	pkt[2] = 0x40;                                       /* Message type */
	_put20(&pkt[3], e->cafcnt);                          /* CAFCNT */
	pkt[5] |= ECM_FLAGS;
	memcpy(&pkt[6], e->seed, 4);                         /* Seed */
	_add_crc(&pkt[1], 9);
	
	mac_golay_encode(pkt + 1, 30);
	mac_write_packet(s, 0, EUROCYPHER_ECM_ADDR, 0, pkt, 0);
}

/* Send the EMM, split over packets that each start with the unit address */
static void _send_emm(vid_t *s)
{
	eurocypher_t *e = &s->mac.ei;
	uint8_t *pkt = e->pkt;
	int i, c, len;
	
	for(c = i = 0; i < e->emm_len; i += len, c++)
	{
		len = e->emm_len - i;
		
		if(len > PACKET_DATA - 5)
		{
			len = PACKET_DATA - 5;
		}
		
		memset(pkt, 0, MAC_PAYLOAD_BYTES);
		
		pkt[0] = PT_UNIT;
		memcpy(&pkt[1], e->unit, 5);
		memcpy(&pkt[6], &e->emm[i], len);
		
		mac_golay_encode(pkt + 1, 30);
		mac_write_packet(s, 0, EUROCYPHER_EMM_ADDR, c, pkt, 0);
	}
}

/* -=- Now and next programme -=- */

#define MSG_PROGRAMME_NAME 0x04
#define MSG_LOCALE 0xFC
#define NAME_FLAGS 0x1F
#define NAME_ATTRIBUTE 0b00000001
#define INFO_MODE 0x01
#define RATING 1
#define LOCALE_FLAGS 0x25
#define NOW_NEXT_PERIOD (4 * EUROCYPHER_ECM_INTERVAL)
#define LOCALE_PERIOD 128

static const char *_programme_name = "     BSB PROGRAMMING\x90     by hacktv\x94 \x94 ";

static const char *_rating_names =
	"U   " "PG  " "PG12" "15  " "18  " "R   " "XXX ";

static const char *_currency = "#  ";

static void _finish_packet(uint8_t pkt[MAC_PAYLOAD_BYTES], uint8_t *msg)
{
	_add_crc(msg, msg[0] - 2);
	mac_golay_encode(pkt + 1, 30);
}

static void _programme_name_packet(uint8_t pkt[MAC_PAYLOAD_BYTES], int programme, const char *name)
{
	uint8_t *msg = &pkt[1];
	size_t len = strlen(name);
	
	if(len > PACKET_DATA - 10)
	{
		len = PACKET_DATA - 10;
	}
	
	memset(pkt, 0, MAC_PAYLOAD_BYTES);
	
	pkt[0] = PT_BROADCAST;
	msg[0] = 8 + len + 2;                                /* Length, including this byte and the CRC */
	msg[1] = MSG_PROGRAMME_NAME | (programme & 3);       /* Message type and programme number */
	msg[2] = 0xFF;
	msg[6] = NAME_FLAGS;
	msg[7] = NAME_ATTRIBUTE;
	memcpy(&msg[8], name, len);
	
	_finish_packet(pkt, msg);
}

/* A programme's guide entry, which in conditional mode is also the ECM */
static void _programme_packet(const eurocypher_t *e, uint8_t pkt[MAC_PAYLOAD_BYTES], uint32_t programme)
{
	uint8_t *msg = &pkt[2];
	
	/* The entry of a programme yet to start carries the seed and parity of its first interval */
	int ahead = e->rotate && programme != (e->cafcnt + 1) / PROGRAMME_INTERVALS;
	uint32_t parity = ahead ? programme * PROGRAMME_INTERVALS - 1 : e->cafcnt;
	
	memset(pkt, 0, MAC_PAYLOAD_BYTES);
	
	pkt[0] = PT_CATEGORY;
	pkt[1] = e->category;
	memcpy(msg, e->ecm, ECM_BYTES);
	/* The ECM carries the key twice: for a unit on this ECM key, and for one already on the next */
	memcpy(&msg[ECM_SESSION_KEY], e->session[programme & 1][0], 8);
	memcpy(&msg[ECM_SESSION_KEY2], e->session[programme & 1][1], 8);
	
	msg[ECM_PROGRAMME] = programme & 3;
	_put20(&msg[ECM_WINDOW], PROGRAMME_INTERVALS);
	_put20(&msg[ECM_END], (programme + 1) * PROGRAMME_INTERVALS - 1);
	msg[ECM_END + 2] |= ((parity & 1) << 4) | (e->conditional ? 0 : ECM_FLAGS);
	msg[ECM_RATING] = RATING << 4;
	
	if(e->conditional)
	{
		memcpy(&msg[ECM_SEED], ahead ? e->start[programme & 1] : e->seed, 4);
	}
	
	_finish_packet(pkt, msg);
}

static void _locale_packet(uint8_t pkt[MAC_PAYLOAD_BYTES])
{
	uint8_t *msg = &pkt[1];
	
	memset(pkt, 0, MAC_PAYLOAD_BYTES);
	
	pkt[0] = PT_BROADCAST;
	msg[0] = 44;                                         /* Length, including this byte and the CRC */
	msg[1] = MSG_LOCALE;                                 /* Message type */
	memset(&msg[2], 0xFF, 8);                            /* Location bitmap */
	msg[10] = LOCALE_FLAGS;
	memcpy(&msg[11], _currency, 3);
	memcpy(&msg[14], _rating_names, 28);
	
	_finish_packet(pkt, msg);
}

static void _send_now_next(vid_t *s, int frame)
{
	eurocypher_t *e = &s->mac.ei;
	uint8_t pkt[MAC_PAYLOAD_BYTES];
	uint8_t fcnt = frame & 0xFF;
	uint32_t programme = (e->cafcnt + 1) / PROGRAMME_INTERVALS;
	int info;
	
	if(fcnt % LOCALE_PERIOD == 64)
	{
		_locale_packet(pkt);
		mac_write_packet(s, 0, EUROCYPHER_EMM_ADDR, 0, pkt, 0);
	}
	
	/* The programme info must go out in the frame before an ECM */
	switch(fcnt % NOW_NEXT_PERIOD)
	{
	case 1 * EUROCYPHER_ECM_INTERVAL - 2: info = 0; break;
	case 1 * EUROCYPHER_ECM_INTERVAL - 0: info = 1; break;
	case 3 * EUROCYPHER_ECM_INTERVAL - 2: info = 0; programme++; break;
	case 3 * EUROCYPHER_ECM_INTERVAL - 0: info = 1; programme++; break;
	default: return;
	}
	
	/* In conditional mode the ECM is the current programme's entry */
	if(info && e->conditional && fcnt % NOW_NEXT_PERIOD == EUROCYPHER_ECM_INTERVAL) return;
	
	if(info)
	{
		_programme_packet(e, pkt, programme);
	}
	else
	{
		_programme_name_packet(pkt, programme, _programme_name);
	}
	
	mac_write_packet(s, 0, EUROCYPHER_ECM_ADDR, 0, pkt, 0);
}

static void _show_ecm(eurocypher_t *e)
{
	int i;
	
	if(!e->shown)
	{
		fprintf(stderr, "\n+--------+-------------+-------------------------+-------------------------+-------------+");
		fprintf(stderr, "\n| CAFCNT |  ECM  seed  |       Control word      |    IM bus byte order    | Chained key |");
		e->shown = 1;
	}
	
	fprintf(stderr, "\n+--------+-------------+-------------------------+-------------------------+-------------+");
	fprintf(stderr, "\n| %05X  | ", e->cafcnt);
	for(i = 0; i < 4; i++) fprintf(stderr, "%02X ", e->seed[i]);
	fprintf(stderr, "| ");
	for(i = 0; i < 8; i++) fprintf(stderr, "%02X ", e->cw[0][i]);
	fprintf(stderr, "| ");
	for(i = 0; i < 8; i++) fprintf(stderr, "%02X ", (uint8_t) ((e->iw[0][1] >> (i * 8)) & 0xFF));
	fprintf(stderr, "| ");
	for(i = 0; i < 4; i++) fprintf(stderr, "%02X ", e->chain[i]);
	fprintf(stderr, "|");
}

/* Switch to the control words for a new interval and begin the next one */
static void _begin_interval(vid_t *s, uint32_t cafcnt)
{
	eurocypher_t *e = &s->mac.ei;
	uint32_t next = (cafcnt + 1) & 0xFFFFF;
	uint8_t seed[4];
	int w;
	
	if(e->job.phase == JOB_IDLE || e->job.cafcnt != cafcnt)
	{
		/* Nothing was prepared for this interval, start with a random seed */
		_random(seed, 4);
		_job_start(e, seed, cafcnt);
	}
	
	_job_step(e, 0);
	
	e->cafcnt = cafcnt;
	memcpy(e->seed, e->job.seed, 4);
	memcpy(e->chain, e->job.chain, 4);
	memcpy(e->cw, e->job.cw, sizeof(e->cw));
	
	/* The receiver seeds the next interval from this one, or from the next programme's ECM if it starts there */
	_job_start(e, e->rotate && (next + 1) % PROGRAMME_INTERVALS == 0 ? e->start[SESSION_SLOT(next)] : e->chain, next);
	
	/* A programme has just ended, so its slot is free for the one after the current */
	if(e->rotate && (cafcnt + 1) % PROGRAMME_INTERVALS == 0)
	{
		_new_session_key(e, !SESSION_SLOT(cafcnt));
	}
	
	for(w = 0; w < 2; w++)
	{
		e->iw[w][0] = e->iw[w][1];
		e->iw[w][1] = _cw_to_iw(e->cw[w]);
	}
	
	if(s->conf.showecm)
	{
		_show_ecm(e);
	}
}

/* Parse len bytes of hex, ignoring spaces and colons */
static int _hex(uint8_t *out, int len, const char *str)
{
	const char *s = str;
	int i, n;
	
	for(i = 0; i < len * 2; s++)
	{
		if(*s == ' ' || *s == ':') continue;
		
		if(*s >= '0' && *s <= '9') n = *s - '0';
		else if(*s >= 'A' && *s <= 'F') n = *s - 'A' + 10;
		else if(*s >= 'a' && *s <= 'f') n = *s - 'a' + 10;
		else return(VID_ERROR);
		
		if((i & 1) == 0) out[i >> 1] = n << 4;
		else out[i >> 1] |= n;
		
		i++;
	}
	
	for(; *s; s++)
	{
		if(*s != ' ' && *s != ':') return(VID_ERROR);
	}
	
	return(VID_OK);
}

/* Parse a 36-bit unit address in hex, with or without a leading 0x */
static int _unit_address(const char *str, uint64_t *address)
{
	char *end;
	
	*address = strtoull(str, &end, 16);
	
	if(end == str || strpbrk(str, "+-") || *address >> 36) return(VID_ERROR);
	
	while(isspace((unsigned char) *end)) end++;
	
	return(*end ? VID_ERROR : VID_OK);
}

static const _unit_t *_find_unit(const uint8_t address[5])
{
	size_t i;
	
	for(i = 0; i < sizeof(_units) / sizeof(_units[0]); i++)
	{
		if(memcmp(_units[i].id, address, 4) == 0) return(&_units[i]);
	}
	
	return(NULL);
}

/* Build the EMM that delivers the ECM key to one unit */
static int _init_emm(eurocypher_t *e, eurocypher_asic_t *g, const char *unit)
{
	uint8_t f[EMM_FIELDS];
	uint8_t *m = e->emm;
	const _unit_t *u;
	uint64_t address;
	int i;
	
	if(_unit_address(unit, &address) != VID_OK)
	{
		fprintf(stderr, "The Eurocypher unit address must be a hex number of up to 9 digits, such as 0xEE019645D.\n");
		return(VID_ERROR);
	}
	
	for(i = 0; i < 5; i++)
	{
		e->unit[i] = (address >> (i * 8)) & 0xFF;
	}
	
	/* An EMM can only be encrypted for a unit whose keys are known */
	u = _find_unit(e->unit);
	
	if(u == NULL)
	{
		fprintf(stderr, "No keys are known for Eurocypher unit 0x%X%08X.\n", (unsigned) (address >> 32), (unsigned) (address & 0xFFFFFFFF));
		return(VID_ERROR);
	}
	
	/* The receiver sets the top bit of the permissions itself */
	memset(f, 0, EMM_FIELDS);
	memcpy(f, _emm_fields, sizeof(_emm_fields));
	f[EMM_PERM + 63] = 0x80;
	
	/* Encrypt the ECM key and its number, which is also the tag, for this unit */
	f[EMM_CATEGORY] = e->category;
	f[EMM_TAG] = e->key_number;
	_emm_seal(g, u, f, e->ecm_key);
	
	/* The EMM as sent: the fields the control byte names, then a count of permission bytes */
	*(m++) = 0;
	*(m++) = EMM_TYPE;
	*(m++) = f[EMM_CTRL];
	*(m++) = 0x5A;
	*(m++) = f[EMM_TAG];
	memcpy(m, &f[EMM_DATA], 8); m += 8;
	*(m++) = 0x00;
	memcpy(m, &f[EMM_SELECT], 9); m += 9;
	*(m++) = 0xD6;
	*(m++) = f[EMM_CATEGORY];
	*(m++) = 0x00;
	*(m++) = 1;
	*(m++) = f[EMM_PERM];
	
	e->emm_len = m - e->emm + 2;
	e->emm[0] = e->emm_len;
	_add_crc(e->emm, e->emm_len - 2);
	
	return(VID_OK);
}

/* Take the key dependent ECM fields from a receiver's own ECM, whose ECM key is not known */
static int _init_captured(eurocypher_t *e, const char *hex)
{
	uint8_t c[CAP_BYTES];
	
	if(_hex(c, CAP_BYTES, hex) != VID_OK)
	{
		fprintf(stderr, "The Eurocypher ECM parameters must be %d hex bytes.\n", CAP_BYTES);
		return(VID_ERROR);
	}
	
	e->category = c[CAP_CATEGORY];
	e->key_number = c[CAP_KEY_NUMBER];
	e->ecm[ECM_KEY_NUMBER] = c[CAP_KEY_NUMBER];
	e->ecm[ECM_OPTIONS] = c[CAP_OPTIONS];
	memcpy(&e->ecm[ECM_PERM], &c[CAP_PERM], 2);
	e->ecm[ECM_MODE] = c[CAP_MODE];
	memcpy(&e->ecm[ECM_TIERS], &c[CAP_TIERS], 8);
	memcpy(e->session[0], &c[CAP_KEY], sizeof(e->session[0]));
	memcpy(e->session[1], &c[CAP_KEY], sizeof(e->session[1]));
	
	fprintf(stderr, "Eurocypher: the ECM belongs to another receiver, so the picture will not descramble here.\n");
	
	return(VID_OK);
}

/* Interval bits that select fast reads, which the receiver works out from the programme length */
static uint32_t _fast_mask(uint32_t window)
{
	uint8_t mid = (window >> 8) & 0xFF, v = mid ? mid : window & 0xFF;
	int n;
	
	for(n = 7; n >= 0 && !(v >> n); n--);
	
	if(n >= 3) return(mid ? ((1 << (n - 2)) - 1) << 8 | 0xFF : (1 << (n - 2)) - 1);
	
	return(mid ? 0xFF >> (2 - n) : 0);
}

/* Prepare the ECM and its session key, and the EMM if a unit address was given */
static int _init_conditional(eurocypher_t *e, const char *captured, const char *unit)
{
	eurocypher_asic_t g;
	
	memset(&g, 0, sizeof(eurocypher_asic_t));
	
	e->conditional = 1;
	e->key_number = KEY_NUMBER;
	e->fast_mask = _fast_mask(PROGRAMME_INTERVALS);
	
	/* The last key selection byte also binds the session key */
	e->state = _emm_fields[EMM_SELECT + 2];
	
	memcpy(e->ecm, _ecm_fields, ECM_BYTES);
	e->ecm[ECM_KEY_NUMBER] = e->key_number;
	memcpy(e->ecm_key, _ecm_key, 7);
	
	if(captured)
	{
		if(_init_captured(e, captured) != VID_OK)
		{
			return(VID_ERROR);
		}
	}
	else
	{
		_new_session_key(e, 0);
		_new_session_key(e, 1);
		e->rotate = 1;
	}
	
	return(unit ? _init_emm(e, &g, unit) : VID_OK);
}

int eurocypher_init(vid_t *s, const char *mode)
{
	eurocypher_t *e = &s->mac.ei;
	int w;
	
	memset(e, 0, sizeof(eurocypher_t));
	
	e->category = CATEGORY;
	
	/* No interval has run yet, and zero is a real interval number */
	e->cafcnt = 0xFFFFFFFF;
	
	if(strcmp(mode, "free") == 0)
	{
		if(s->conf.eurocypher_ecm || s->conf.eurocypher_emm)
		{
			fprintf(stderr, "Eurocypher free access mode takes no ECM or EMM options.\n");
			return(VID_ERROR);
		}
		
		memcpy(e->mask[0], _free_access_mask, 8);
		memcpy(e->mask[1], _free_access_mask, 8);
		e->ecm[ECM_LEN] = ECM_BYTES;
		e->ecm[ECM_MODE] = INFO_MODE;
	}
	else if(strcmp(mode, "conditional") == 0)
	{
		if(_init_conditional(e, s->conf.eurocypher_ecm, s->conf.eurocypher_emm) != VID_OK)
		{
			return(VID_ERROR);
		}
	}
	else
	{
		fprintf(stderr, "Unrecognised Eurocypher mode.\n");
		return(VID_ERROR);
	}
	
	_begin_interval(s, 0);
	
	for(w = 0; w < 2; w++)
	{
		e->iw[w][0] = e->iw[w][1];
	}
	
	return(VID_OK);
}

void eurocypher_next_frame(vid_t *s, int frame)
{
	eurocypher_t *e = &s->mac.ei;
	uint32_t cafcnt = ((uint32_t) frame >> 8) & 0xFFFFF;
	uint8_t fcnt = frame & 0xFF;
	int i;
	
	if(cafcnt != e->cafcnt)
	{
		_begin_interval(s, cafcnt);
	}
	else
	{
		/* Do a little of the next interval's derivation */
		_job_step(e, EUROCYPHER_CLOCKS_PER_FRAME);
	}
	
	/* A new control word takes effect one frame after CAFCNT changes */
	i = (fcnt == 0 ? 0 : 1);
	s->mac.cw = e->iw[0][i];
	s->mac.cw_video = e->iw[1][i];
	
	if((fcnt % EUROCYPHER_ECM_INTERVAL) == 1)
	{
		if(e->conditional)
		{
			_programme_packet(e, e->pkt, (cafcnt + 1) / PROGRAMME_INTERVALS);
			mac_write_packet(s, 0, EUROCYPHER_ECM_ADDR, 0, e->pkt, 0);
		}
		else
		{
			_send_ecm_free(s);
		}
	}
	
	if(e->emm_len && (fcnt % EUROCYPHER_EMM_INTERVAL) == EUROCYPHER_EMM_INTERVAL / 2)
	{
		_send_emm(s);
	}
	
	_send_now_next(s, frame);
}
