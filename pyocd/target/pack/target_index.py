# pyOCD debugger
# Copyright (c) 2026 Arm Limited
# SPDX-License-Identifier: Apache-2.0
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

from dataclasses import dataclass
import os
from pathlib import Path
import re
from typing import Dict, List, Optional, Tuple, Union
from urllib.parse import unquote, urlsplit
from xml.etree import ElementTree

from .cmsis_pack import CmsisPack, CmsisPackDevice, MalformedCmsisPackError
from .. import normalise_target_type_name
from ...core.exceptions import TargetSupportError
from ...utility.cmsis_pack import get_cmsis_pack_root


class TargetIndexError(TargetSupportError):
    """@brief Base class for target-index failures."""


class TargetIndexNotFoundError(TargetIndexError):
    """@brief The target index does not exist."""


class MalformedTargetIndexError(TargetIndexError):
    """@brief The index is not well-formed XML or lacks required device metadata."""


class UnsupportedTargetIndexError(TargetIndexError):
    """@brief The target-index schema version is not supported."""


class TargetIndexProviderError(TargetIndexError):
    """@brief An indexed pack provider cannot be selected or loaded."""


@dataclass(frozen=True)
class TargetIndexProvider:
    """@brief Identity and PDSC directory URL of a pack providing device support."""
    vendor: str
    name: str
    version: str
    url: str

    @property
    def pack_id(self) -> str:
        return f"{self.vendor}::{self.name}@{self.version}"

    @property
    def version_key(self) -> Tuple:
        """@brief Semantic-version precedence, ignoring build metadata."""
        release, separator, prerelease = self.version.partition(':')[0].partition('+')[0].partition('-')
        if not re.fullmatch(r'[0-9]+(?:\.[0-9]+){0,2}', release):
            raise TargetIndexProviderError(f"Invalid provider version {self.version!r} for {self.pack_id}")
        try:
            # cpackget allows leading zeros and omitted minor or patch components.
            numbers = (*map(int, release.split('.')), 0, 0)[:3]
            parts = prerelease.split('.') if separator else []
            # Numeric prerelease identifiers sort before text identifiers.
            prerelease_key = tuple((0, int(part)) if part.isdecimal() else (1, part) for part in parts)
        except ValueError as err:
            raise TargetIndexProviderError(f"Invalid provider version {self.version!r} for {self.pack_id}") from err
        return numbers, not separator, prerelease_key

    @property
    def pack_path(self) -> Path:
        """@brief Decode the provider location without accessing its directory.

        Only absolute file URLs are supported. Validate lazily so an unusable provider does not
        prevent looking up unrelated devices. Directory/PDSC existence is checked when loading a pack.
        """
        try:
            parsed = urlsplit(self.url)
            if parsed.scheme.lower() != 'file' or not parsed.path.startswith('/'):
                raise ValueError("expected an absolute file URL")
            if parsed.query or parsed.fragment:
                raise ValueError("file URL must not contain a query or fragment")
            if re.search(r'%(?![0-9a-fA-F]{2})', self.url):
                raise ValueError("invalid percent escape in file URL")

            host = unquote(parsed.netloc, errors='strict')
            if any(char in host for char in '@:/\\'):
                raise ValueError("file URL authority must be a host name")
            path = unquote(parsed.path, errors='strict')
            if host and host.lower() != 'localhost':
                path = '//' + host + path
            elif path.startswith('//'):
                path = '//' + path.lstrip('/')
            elif os.name == 'nt' and re.match(r'^/[A-Za-z]:', path):
                path = path[1:]
            result = Path(path)
            if '\0' in str(result) or not result.is_absolute():
                raise ValueError("file URL does not identify an absolute path on this platform")
            return result
        except (ValueError, OSError) as err:
            raise TargetIndexProviderError(f"Invalid provider URL {self.url!r} for {self.pack_id}: {err}") from err


@dataclass(frozen=True)
class TargetIndexDevice:
    """@brief Concrete device identity and its providing pack."""
    vendor: str
    name: str
    provider: TargetIndexProvider


class AmbiguousTargetIndexDeviceError(TargetIndexError):
    """@brief Multiple indexed devices/providers match a requested target name."""
    def __init__(self, name: str, matches: Tuple[TargetIndexDevice, ...], index_path: Path) -> None:
        self.matches = matches
        candidates = '; '.join(
            f"{dev.vendor}::{dev.name} [{dev.provider.pack_id}] ({dev.provider.url})" for dev in matches)
        super().__init__(f"Target {name!r} is ambiguous in target index '{index_path}': {candidates}. "
                         "Select a provider explicitly with --pack PATH.")


class TargetIndex:
    """@brief Read-only view of the installed CMSIS-Pack target index.

    Reads index.tidx as emitted by cpackget (TargetIndex.xsd, schema 1.0.0). Only device metadata
    is consumed. Board descriptions and optional metadata are left to other consumers.
    Construction, lookup, and enumeration do not open packs. Only load_device() reads a provider's PDSC.
    Parsed providers are reused within this index instance, never shared across instances.
    No targets are registered, and no filesystem changes or network requests are made.
    """
    SUPPORTED_SCHEMA_VERSION = '1.0.0'

    def __init__(self, path: Optional[Union[str, Path]] = None) -> None:
        self._path = Path(path) if path is not None else get_cmsis_pack_root() / '.Targets' / 'index.tidx'
        try:
            root = ElementTree.parse(self._path).getroot()
        except FileNotFoundError as err:
            raise TargetIndexNotFoundError(f"Target index '{self._path}' does not exist") from err
        except (ElementTree.ParseError, LookupError, ValueError) as err:
            raise MalformedTargetIndexError(f"Malformed target index '{self._path}': {err}") from err
        except OSError as err:
            raise TargetIndexError(f"Cannot read target index '{self._path}': {err}") from err

        if root.tag != 'index':
            raise MalformedTargetIndexError(f"Target index '{self._path}' must have an 'index' root element")
        version = self._required_attribute(root, 'schemaVersion')
        if version != self.SUPPORTED_SCHEMA_VERSION:
            raise UnsupportedTargetIndexError(
                f"Unsupported target-index schema version {version!r} in '{self._path}'; "
                f"supported version is {self.SUPPORTED_SCHEMA_VERSION}")

        for tag in ('vendor', 'url'):
            element = self._required_element(root, tag)
            if not (element.text or '').strip():
                raise MalformedTargetIndexError(f"Target index '{self._path}' has an empty '{tag}' element")
        devices = self._required_element(root, 'devices')
        self._required_element(root, 'boards')

        entries = []
        seen = set()
        providers: Dict[Tuple[str, str, str, str], TargetIndexProvider] = {}
        self._devices_by_name: Dict[str, List[TargetIndexDevice]] = {}
        for element in devices.findall('device'):
            vendor = self._required_attribute(element, 'vendor')
            name = self._required_attribute(element, 'name')
            pdsc = self._required_element(element, 'pdsc')
            provider_key = (
                self._required_attribute(pdsc, 'vendor'),
                self._required_attribute(pdsc, 'name'),
                self._required_attribute(pdsc, 'version'),
                self._required_attribute(pdsc, 'url'),
                )
            provider = providers.get(provider_key)
            if provider is None:
                provider = TargetIndexProvider(*provider_key)
                providers[provider_key] = provider
            # Identity comparisons ignore case, but preserve punctuation to detect normalization collisions.
            key = (vendor.casefold(), name.casefold(), provider)
            if key in seen:
                continue
            seen.add(key)
            device = TargetIndexDevice(vendor, name, provider)
            entries.append(device)
            self._devices_by_name.setdefault(normalise_target_type_name(name), []).append(device)
        self._devices = tuple(entries)
        self._devices_by_provider: Dict[TargetIndexProvider, Dict[str, List[CmsisPackDevice]]] = {}

    @property
    def path(self) -> Path:
        return self._path

    @property
    def devices(self) -> Tuple[TargetIndexDevice, ...]:
        """@brief Enumerate devices without loading packs or modifying the target registry."""
        return self._devices

    def find_device(self, name: str, vendor: Optional[str] = None) -> Optional[TargetIndexDevice]:
        """@brief Return one device, None for a miss, or raise on ambiguous matches.

        Uses exact pyOCD target-name normalization, with an optional case-insensitive device-vendor
        filter. Vendor is separate from the pack vendor. Runtime lookup never uses substring matching.
        For duplicate entries for the same device and pack, prefer the highest version and then a
        local copy. Different device or pack identities remain ambiguous.
        """
        matches = self._devices_by_name.get(normalise_target_type_name(name), [])
        if vendor is not None:
            vendor = vendor.casefold()
            matches = [dev for dev in matches if dev.vendor.casefold() == vendor]
        if len(matches) > 1:
            identities = {(dev.vendor.casefold(), dev.name.casefold(),
                           dev.provider.vendor.casefold(), dev.provider.name.casefold()) for dev in matches}
            if len(identities) == 1:
                matches = self._select_pack_copies(matches)
            if len(matches) > 1:
                raise AmbiguousTargetIndexDeviceError(name, tuple(matches), self._path)
        return matches[0] if matches else None

    def _select_pack_copies(self, matches: List[TargetIndexDevice]) -> List[TargetIndexDevice]:
        versions: Dict[Tuple, List[TargetIndexDevice]] = {}
        for dev in matches:
            versions.setdefault(dev.provider.version_key, []).append(dev)
        latest = versions[max(versions)]
        if len(latest) == 1 or self._path.parent.name.casefold() != '.targets':
            return latest

        # The index stores directory URLs without identifying how each pack was registered.
        try:
            pack_root = self._path.parent.parent.resolve()
            local = [dev for dev in latest if not dev.provider.pack_path.resolve().is_relative_to(pack_root)]
        except (OSError, RuntimeError) as err:
            raise TargetIndexProviderError(f"Cannot resolve provider paths in '{self._path}': {err}") from err
        return local or latest

    def load_device(self, name: str) -> CmsisPackDevice:
        """@brief Load one indexed device from its provider without registering a target.

        The returned device retains its pack for subsequent file access. Missing or ambiguous entries
        and unusable providers raise TargetIndexError; the caller handles logging and registration.
        """
        entry = self.find_device(name)
        if entry is None:
            raise TargetIndexError(f"Target {name!r} is not listed in target index '{self._path}'")
        provider_path = entry.provider.pack_path
        try:
            provider_devices = self._devices_by_provider.get(entry.provider)
            if provider_devices is None:
                if not provider_path.is_dir():
                    raise TargetIndexProviderError(
                        f"Indexed pack directory '{provider_path}' does not exist or is not a directory")
                pack = CmsisPack(provider_path)
                provider_devices = {}
                for dev in pack.devices:
                    provider_devices.setdefault(dev.part_number.casefold(), []).append(dev)
                self._devices_by_provider[entry.provider] = provider_devices
            device_vendor = entry.vendor.split(':')[0].casefold()
            devices = [dev for dev in provider_devices.get(entry.name.casefold(), [])
                       if dev.vendor.casefold() == device_vendor]
        except (ElementTree.ParseError, ValueError, LookupError, MalformedCmsisPackError, OSError) as err:
            raise TargetIndexProviderError(f"Invalid PDSC in '{provider_path}': {err}") from err
        if len(devices) != 1:
            raise TargetIndexProviderError(
                f"Indexed PDSC in '{provider_path}' must contain exactly one device "
                f"{entry.vendor}::{entry.name}; found {len(devices)}")
        return devices[0]

    def _required_attribute(self, element: ElementTree.Element, name: str) -> str:
        value = element.get(name, '').strip()
        if not value:
            raise MalformedTargetIndexError(
                f"Target index '{self._path}': '{element.tag}' requires a non-empty '{name}' attribute")
        return value

    def _required_element(self, parent: ElementTree.Element, tag: str) -> ElementTree.Element:
        elements = parent.findall(tag)
        if len(elements) != 1:
            raise MalformedTargetIndexError(
                f"Target index '{self._path}': '{parent.tag}' requires exactly one '{tag}' element")
        return elements[0]
