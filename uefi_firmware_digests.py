from uefi_firmware.uefi import *

from pathlib import Path
import hashlib
import subprocess
import os
import shutil
import tempfile

#scrtm for various uefi firmware types
firmware_type_scrtm={
    "smc": {"sha256":'0xd4720b4009438213b803568017f903093f6bea8ab47d283db32b6eabedbbf155'}, #For Supermicro
    "SMC": {"sha256":'0xd4720b4009438213b803568017f903093f6bea8ab47d283db32b6eabedbbf155'}, #For Supermicro
    "lenovo": {"sha256":'0xd4720b4009438213b803568017f903093f6bea8ab47d283db32b6eabedbbf155'}, #? for Lenovo
    "Lenovo": {"sha256":'0xd4720b4009438213b803568017f903093f6bea8ab47d283db32b6eabedbbf155'}, #? for Lenovo
    "inspur": {"sha256":'0x000000000000000000000000000000000000000000000000000000000000000'}, #? for Inspur
    "Inspur": {"sha256":'0x000000000000000000000000000000000000000000000000000000000000000'}, #? for Inspur
    "edk2": {"sha256":'0x000000000000000000000000000000000000000000000000000000000000000'} #? for EDK2
}

vols = []

# Extract digests of PEI/DXE Firmware Volumes
def extract_digests_pei_dxe(firmware_volume):
    global vols
    cur_vol = None
    
    fv_fs = firmware_volume.objects #List of FirmwareFileSystem objects in a FirmwareVolume

    #For each filesystem
    for fs in fv_fs:
        fls = fs.objects    #List of FirmwareFile objects in a FirmwareFileSystem

        #For each file
        for fl in fls:
            if fl.type == 0x04 or fl.type == 0x05:  #pei.core or dxe.core file
                dgst = digest('sha256', firmware_volume._data)
                #print("fv_digest {}".format(dgst))
                cur_vol = dict(sha256='0x'+dgst)
                vols.append(cur_vol)
                return vols
                
            # See if it contains a section which further contains GUID-Defined section for next level of Firmware Volumes
            
            fl_sections = fl.objects #List of FirmwareFileSystemSection objects in a FirmwareFile
            #For each section in the file
            for sec in fl_sections:
                sections = sec.to_dict()
                if sections.get('type',0) == 0x02:  #GUID-Defined section type
                    guid_sections = sec.objects  #List of GuidDefinedSection objects in a FirmwareFileSystemSection

                    # For each GUID-Defined section
                    for gsec in guid_sections:
                        guid_subsections = gsec.objects  #List of subsections in GuidDefinedSection

                        #For each subsection
                        for gsubsec in guid_subsections:
                            if gsubsec.type  == 0x17:  #Firmware Volume Image
                                gfvs = gsubsec.objects   #List of FirmwareVolume objects in a subsection
                                
                                #For each FirmwareVolume in a subsection
                                for gfv in gfvs:
                                    gfv_fs = gfv.objects   #List of FirmwareFileSystem objects in FirmwareVolume

                                    #For each filesystem
                                    for gfs in gfv_fs:
                                        gfls = gfs.objects   #List of FirmwareFile objects in a FirmwareFileSystem
                                        
                                        #For each file
                                        for gfl in gfls:
                                            if gfl.type == 0x04 or gfl.type == 0x05:  #pei.core or dxe.core file
                                                g_dgst = digest('sha256', gfv._data)
                                                #print("gfv_digest {}".format(g_dgst))
                                                cur_vol = dict(sha256='0x'+g_dgst)
                                                vols.append(cur_vol)

 # Extract the digest (i.e. secure hash) of given data using a given algorith e.g. sha256
def digest(algo: str, data):
    h = hashlib.new(algo)
    h.update(data)
    return(h.hexdigest())

# For the given firmware image, extract the digest of the firmware volumes with PEI/DXE section
def extract_firmware_digests(firmware_pathname: str):
    try:
        with open(firmware_pathname, 'rb') as fh:
            data = fh.read()
    except Exception as e:
        print("Error: cannot read file (%s) (%s)." % (firmware_pathname, str(e)))

    #Get list of firmware volumes
    volumes = search_firmware_volumes (data)
    if len(volumes) == 0:
        print ("No firmware volume found!")
        return None 
    
    # Process each volume
    for index  in volumes:
        datastart = index - 40
        name = index - 40
        firmware_volume = FirmwareVolume(data[datastart:], name)

        #print("index=%d" %(name))
         
        if not firmware_volume.valid_header or  not firmware_volume.process():
            return
  
        #For debugging
        #firmware_volume.showinfo()
        #Path(tempdir).mkdir (parents=True, exist_ok=True)
        #firmware_volume.dump(tempdir)

        #Extract the digests
        extract_digests_pei_dxe(firmware_volume)

# Extract digests of Lenovo BIOS
def extract_lenovo_digests(firmware_pathname: str):
    global tempdir

    # Unzip the .uxz file to get .upd file
    params = ['unzip', firmware_pathname, '-d', tempdir,]
    proc = subprocess.Popen(params, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, encoding="utf-8")
    log, stderr = proc.communicate()
    if proc.returncode != 0:
        raise Exception(
            f'exec of {params} failed: returncode={proc.returncode}, stderr={stderr}')

    # Skip the first 9 blocks of the .upd file to get the tar file
    basename_without_ext = os.path.splitext(os.path.basename(firmware_pathname))[0]
    filename_upd = basename_without_ext + '.upd'
    filename_upd_path = os.path.join(tempdir,filename_upd)
    temp_upd_path = os.path.join(tempdir,'tmp.upd')
    params = ['dd', "if={}".format(filename_upd_path), 'bs=4096', 'skip=9', "of={}".format(temp_upd_path)]
    proc = subprocess.Popen(params, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, encoding="utf-8")
    log, stderr = proc.communicate()
    if proc.returncode != 0:
        raise Exception(
            f'exec of {params} failed: returncode={proc.returncode}, stderr={stderr}')

    # Untar the tar file to get .Fv files
    params = ['tar', 'zxvf', temp_upd_path, '-C', tempdir,]
    proc = subprocess.Popen(params, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, encoding="utf-8")
    log, stderr = proc.communicate()
    if proc.returncode != 0:
        raise Exception(
            f'exec of {params} failed: returncode={proc.returncode}, stderr={stderr}')

    # Get the digest of FV_MAIN_SIGNED.Fv
    fv_main_signed = os.path.join(tempdir, 'FV_MAIN_SIGNED.Fv')
    try:
        with open(fv_main_signed, 'rb') as fh:
            data = fh.read()
    except Exception as e:
        print("Error: cannot read file (%s) (%s)." % (fv_main_signed, str(e)))
    dgst = digest('sha256', data)
    cur_vol = dict(sha256='0x'+dgst)
    vols.append(cur_vol)

    # Get the digest of FV_MAIN_SIGNED_ROME.Fv
    fv_main_signed_rome = os.path.join(tempdir, 'FV_MAIN_SIGNED_ROME.Fv')
    try:
        with open(fv_main_signed_rome, 'rb') as fh:
            data = fh.read()
    except Exception as e:
        print("Error: cannot read file (%s) (%s)." % (fv_main_signed_rome, str(e)))
    dgst_rome = digest('sha256', data)
    cur_vol = dict(sha256='0x'+dgst_rome)
    vols.append(cur_vol)

# For the given firmware image, extract scrtm and digests of the firmware volumes
def extract_firmware_scrtm_digests(firmware_type: str, firmware_pathname: str)->dict:
    global tempdir
    
    if (firmware_type not in firmware_type_scrtm.keys()):
        print("Firmware type={} is invalid.".format(firmware_type))
        return None 

    tempdir=tempfile.mkdtemp(prefix="uefi-firmware-digests-")
        
    #Get the scrtm for the firmware_type          
    scrtm_value = firmware_type_scrtm.get(firmware_type,0)

    #Get the digest of the firmware volumes
    if firmware_type == "lenovo" or firmware_type == "Lenovo":
        extract_lenovo_digests(firmware_pathname)
    else:
        extract_firmware_digests(firmware_pathname)

    shutil.rmtree(tempdir)

    if vols:	        
        #Create the dictotinary
        firmware_scrtm_digests=dict(filename=os.path.basename(firmware_pathname),
                                scrtm=scrtm_value,
                                post_code=vols,)
        #print(firmware_scrtm_digests)

        # Return the dictionary
        return (firmware_scrtm_digests)
