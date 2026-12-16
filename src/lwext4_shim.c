/* Narrow C surface over lwext4 for src/rwfs.rs, so Rust never has to mirror
 * lwext4's struct layouts. lwext4 keeps global state: one mount at a time, and
 * the Rust side serialises every call. All functions return 0 or an errno. */
#include <stdio.h>
#include <string.h>

#include <ext4_extent.h>
#include <ext4.h>
#include <ext4_blockdev.h>
#include <ext4_errno.h>
#include <ext4_fs.h>
#include <ext4_inode.h>
#include <ext4_super.h>

#define DEV "luks"
#define MP "/m/"
#define SECTOR 512

typedef int (*rw_read_fn)(void *user, void *buf, uint64_t sector, uint32_t count);
typedef int (*rw_write_fn)(void *user, const void *buf, uint64_t sector, uint32_t count);
typedef void (*rw_entry_fn)(void *user, const uint8_t *name, uint32_t len);

struct rw_stat {
	uint64_t size;
	uint32_t inode;
	uint32_t mode;
	uint32_t mtime;
	uint32_t links;
};

static rw_read_fn s_read;
static rw_write_fn s_write;
static uint8_t s_sector_buf[SECTOR];
static struct ext4_blockdev_iface s_iface;
static struct ext4_blockdev s_bdev;
/* A failed ext4_umount leaves the mount registered, and the next ext4_mount
 * would then silently reuse it with dangling pointers. */
static int s_stuck;

static int dev_nop(struct ext4_blockdev *bdev)
{
	(void)bdev;
	return EOK;
}

static int dev_read(struct ext4_blockdev *bdev, void *buf, uint64_t id, uint32_t cnt)
{
	return s_read(bdev->bdif->p_user, buf, id, cnt);
}

static int dev_write(struct ext4_blockdev *bdev, const void *buf, uint64_t id, uint32_t cnt)
{
	return s_write(bdev->bdif->p_user, buf, id, cnt);
}

int rw_mount(rw_read_fn read, rw_write_fn write, void *user, uint64_t sectors)
{
	struct ext4_sblock *sb;
	int r;

	if (s_stuck)
		return EIO;

	s_read = read;
	s_write = write;
	memset(&s_iface, 0, sizeof(s_iface));
	memset(&s_bdev, 0, sizeof(s_bdev));
	s_iface.open = dev_nop;
	s_iface.close = dev_nop;
	s_iface.bread = dev_read;
	s_iface.bwrite = dev_write;
	s_iface.ph_bsize = SECTOR;
	s_iface.ph_bcnt = sectors;
	s_iface.ph_bbuf = s_sector_buf;
	s_iface.p_user = user;
	s_bdev.bdif = &s_iface;
	s_bdev.part_size = sectors * SECTOR;

	r = ext4_device_register(&s_bdev, DEV);
	if (r != EOK)
		return r;
	r = ext4_mount(DEV, MP, false);
	if (r != EOK) {
		ext4_device_unregister(DEV);
		return r;
	}

	/* An unsupported ro_compat feature silently turns the mount read-only,
	 * and without a journal an interrupted write corrupts the volume. */
	r = ext4_get_sblock(MP, &sb);
	if (r == EOK && (s_bdev.fs->read_only || !ext4_sb_feature_com(sb, EXT4_FCOM_HAS_JOURNAL)))
		r = ENOTSUP;
	if (r == EOK)
		r = ext4_recover(MP);
	if (r == EOK)
		r = ext4_journal_start(MP);
	if (r != EOK) {
		s_stuck = ext4_umount(MP) != EOK;
		ext4_device_unregister(DEV);
	}
	return r;
}

int rw_unmount(void)
{
	int journal = ext4_journal_stop(MP);
	int umount = ext4_umount(MP);

	s_stuck = umount != EOK;
	ext4_device_unregister(DEV);
	return journal != EOK ? journal : umount;
}

int rw_stat(const char *path, struct rw_stat *out)
{
	struct ext4_inode inode;
	struct ext4_sblock *sb;
	int r = ext4_get_sblock(MP, &sb);

	if (r == EOK)
		r = ext4_raw_inode_fill(path, &out->inode, &inode);
	if (r != EOK)
		return r;
	out->size = ext4_inode_get_size(sb, &inode);
	out->mode = ext4_inode_get_mode(sb, &inode);
	out->mtime = ext4_inode_get_modif_time(&inode);
	out->links = ext4_inode_get_links_cnt(&inode);
	return EOK;
}

int rw_space(uint64_t *total, uint64_t *available)
{
	struct ext4_mount_stats st;
	int r = ext4_mount_point_stats(MP, &st);

	if (r != EOK)
		return r;
	*total = st.blocks_count * st.block_size;
	*available = st.free_blocks_count * st.block_size;
	return EOK;
}

int rw_list(const char *path, rw_entry_fn entry, void *user)
{
	const ext4_direntry *de;
	ext4_dir dir;
	int r = ext4_dir_open(&dir, path);

	if (r != EOK)
		return r;
	while ((de = ext4_dir_entry_next(&dir)) != NULL) {
		if (de->inode)
			entry(user, de->name, de->name_length);
	}
	return ext4_dir_close(&dir);
}

/* New entries get the owner of their parent, so Linux users can use them. */
static int set_attributes(const char *path, const char *parent, uint32_t mode, uint32_t now)
{
	uint32_t uid, gid;
	int r = ext4_owner_get(parent, &uid, &gid);

	if (r == EOK)
		r = ext4_owner_set(path, uid, gid);
	if (r == EOK)
		r = ext4_mode_set(path, mode);
	if (r == EOK)
		r = ext4_mtime_set(path, now);
	if (r == EOK)
		r = ext4_ctime_set(path, now);
	if (r == EOK)
		r = ext4_atime_set(path, now);
	return r;
}

int rw_create(const char *path, const char *parent, uint32_t now)
{
	ext4_file f;
	int r = ext4_fopen2(&f, path, O_RDWR | O_CREAT | O_EXCL);

	if (r != EOK)
		return r;
	ext4_fclose(&f);
	return set_attributes(path, parent, 0644, now);
}

int rw_mkdir(const char *path, const char *parent, uint32_t now)
{
	int r = ext4_dir_mk(path);

	return r != EOK ? r : set_attributes(path, parent, 0755, now);
}

int rw_read(const char *path, uint64_t offset, void *buf, size_t len, size_t *done)
{
	ext4_file f;
	int r = ext4_fopen2(&f, path, O_RDONLY);

	*done = 0;
	if (r != EOK)
		return r;
	if (offset < ext4_fsize(&f)) {
		r = ext4_fseek(&f, (int64_t)offset, SEEK_SET);
		if (r == EOK)
			r = ext4_fread(&f, buf, len, done);
	}
	ext4_fclose(&f);
	return r;
}

int rw_block_size(uint32_t *size)
{
	struct ext4_sblock *sb;
	int r = ext4_get_sblock(MP, &sb);

	if (r == EOK)
		*size = ext4_sb_get_block_size(sb);
	return r;
}

/* The run of blocks that starts at a file block: where it is on the volume, or
 * 0 if it reads as zeros. ENOTSUP for files that do not use extents. */
int rw_map(uint32_t inode, uint32_t block, uint32_t max, uint64_t *start, uint32_t *count)
{
	struct ext4_inode_ref ref;
	ext4_fsblk_t found = 0;
	int put, r = ext4_fs_get_inode_ref(s_bdev.fs, inode, &ref);

	if (r != EOK)
		return r;
	if (ext4_inode_has_flag(ref.inode, EXT4_INODE_FLAG_EXTENTS))
		r = ext4_extent_get_blocks(&ref, block, max, &found, false, count);
	else
		r = ENOTSUP;
	put = ext4_fs_put_inode_ref(&ref);
	*start = found;
	if (*count == 0)
		*count = 1; /* a hole, of unknown length */
	return r != EOK ? r : put;
}

/* offset must not be past the end of the file: lwext4 cannot leave holes. */
int rw_write(const char *path, uint64_t offset, const void *buf, size_t len, size_t *done)
{
	ext4_file f;
	int r = ext4_fopen2(&f, path, O_RDWR);

	*done = 0;
	if (r != EOK)
		return r;
	r = ext4_fseek(&f, (int64_t)offset, SEEK_SET);
	if (r == EOK)
		r = ext4_fwrite(&f, buf, len, done);
	ext4_fclose(&f);
	return r;
}

int rw_shrink(const char *path, uint64_t size)
{
	ext4_file f;
	int r = ext4_fopen2(&f, path, O_RDWR);

	if (r != EOK)
		return r;
	r = ext4_ftruncate(&f, size);
	ext4_fclose(&f);
	return r;
}

int rw_set_mtime(const char *path, uint32_t mtime)
{
	return ext4_mtime_set(path, mtime);
}

int rw_set_mode(const char *path, uint32_t mode)
{
	return ext4_mode_set(path, mode);
}

int rw_rename(const char *from, const char *to)
{
	return ext4_frename(from, to);
}

int rw_remove_file(const char *path)
{
	return ext4_fremove(path);
}

/* ext4_dir_rm is recursive: the caller checks that the directory is empty. */
int rw_remove_dir(const char *path)
{
	return ext4_dir_rm(path);
}
